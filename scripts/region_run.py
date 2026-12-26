"""Serve ONE private job on a JIT runner, only if this machine is really in the pinned region.
The relay hands the config out to a link that REPORTED the region; this module does not trust that: it reads IMDS again itself, right before the runner starts,
and starts nothing (config released) when the region is not exactly the wanted one or cannot be read. No path here runs a payload outside the region."""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path
import urllib.request

VERSION = "2.338.0"
ASSETS = {
    "linux": ("actions-runner-linux-x64-%s.tar.gz", "af4b794c1bc41d73d40535e3fe092a39f9679cd8d965954c2aca25a05ca41d32"),
    "windows": ("actions-runner-win-x64-%s.zip", "f48e0750a21812bca5f82de5f7f5aeae71abee647fab5a582f1742d07eba455f"),   # the checksum the official release notes list
}
ASSET = ASSETS["linux"]
MAX_SECONDS = 350 * 60


def host_os():
    return {"Windows": "windows", "Darwin": "macos"}.get(platform.system(), "linux")


def work_root():
    """Where the runner and its _work folder live. On hosted Windows runners the default temp folder is on C:, which is small; RUNNER_TEMP (D:\\a\\_temp there) is on the big D: drive,
    and these jobs mount large VHDs. Falls back to the default temp folder when RUNNER_TEMP is not set or not a directory (Linux behaves as before: RUNNER_TEMP is /home/runner/work/_temp)."""
    path = os.environ.get("RUNNER_TEMP", "")
    return path if path and os.path.isdir(path) else None


def region_ok(wanted, read_region):
    """True only when IMDS (read now, by this machine) says exactly the wanted bare Azure region. Unreadable, AWS, or different: False (fail closed)."""
    if not wanted or not re.fullmatch(r"[a-z0-9]{2,32}", wanted):
        return False
    return read_region() == wanted


def child_environment(source):
    return {k: v for k, v in source.items() if not k.upper().startswith(("GITHUB_", "ACTIONS_", "RUNNER_", "RELAY_", "SWEEP_")) and k.upper() not in {"GH_TOKEN", "GH_ENTERPRISE_TOKEN"}}


def download(root, os_name=None):
    asset = ASSETS.get(os_name or host_os())
    if asset is None:
        raise RuntimeError("No official runner package for this OS")
    name = asset[0] % VERSION
    archive = root / name
    with urllib.request.urlopen("https://github.com/actions/runner/releases/download/v%s/%s" % (VERSION, name), timeout=120) as r, archive.open("wb") as out:
        shutil.copyfileobj(r, out)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != asset[1]:
        raise RuntimeError("Official runner download checksum mismatch")
    runner = root / "runner"
    runner.mkdir()
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive) as package:
            package.extractall(runner)
    else:
        with tarfile.open(archive) as package:
            package.extractall(runner, filter="data")
    return runner


def serve(runner, jit, timeout=MAX_SECONDS):
    result = []
    command = ["cmd.exe", "/d", "/c", "run.cmd"] if host_os() == "windows" else ["./run.sh"]   # the same start the live relay-host.py uses on Windows
    process = subprocess.Popen(command + ["--jitconfig", jit], cwd=runner, env=child_environment(os.environ), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")

    def drain():
        for line in process.stdout:
            if re.search(r": Running job: ", line):
                print("Private job started (output stays in private logs)", flush=True)
            m = re.search(r": Job .+ completed with result: (Succeeded|Failed|Canceled)\s*$", line)
            if m:
                result.append(m.group(1))
        process.stdout.close()
    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if host_os() == "windows":   # run.cmd starts the listener as a child: kill the whole tree
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True)
        process.kill(); process.wait()
        raise RuntimeError("Runner deadline exceeded") from None
    thread.join(timeout=10)
    return result[-1] if result else "NoJob"


def run_region(answer, run_id, read_region, release, log, serve_fn=None, download_fn=None, host_os_fn=None):
    """answer: the relay's claim answer {claim, region, jit}. Returns the outcome word. The IMDS re-check comes first; a mismatch releases the config (the relay puts the job back to seeking)."""
    wanted = answer.get("region")
    if not region_ok(wanted, read_region):
        log("Region check failed on this machine: not starting the runner")
        try:
            release()
        except Exception:
            pass
        return "RegionMismatch"
    jit = answer["jit"]
    print("::add-mask::" + jit, flush=True)
    log("Region verified by IMDS on this machine: " + wanted)
    host_os_fn = host_os_fn or host_os
    expected = str(answer.get("os") or "linux")   # the relay says which OS the job needs; this machine must be that OS (it is checked on the relay as well)
    if expected != host_os_fn() or (serve_fn is None and expected not in ASSETS):
        log("OS check failed on this machine: not starting the runner")
        try:
            release()
        except Exception:
            pass
        return "WrongOs"
    # ignore_cleanup_errors: a file the finished job left locked (Windows) must not turn a finished private job into a failed link
    with tempfile.TemporaryDirectory(prefix="region-", dir=work_root(), ignore_cleanup_errors=True) as temp:
        runner = (download_fn or (lambda p: download(p, expected)))(Path(temp))
        outcome = (serve_fn or serve)(runner, jit)
    log("Private job " + outcome)
    return outcome
