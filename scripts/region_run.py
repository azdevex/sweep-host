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
from pathlib import Path
import urllib.request

VERSION = "2.338.0"
ASSET = ("actions-runner-linux-x64-%s.tar.gz", "af4b794c1bc41d73d40535e3fe092a39f9679cd8d965954c2aca25a05ca41d32")
MAX_SECONDS = 350 * 60


def region_ok(wanted, read_region):
    """True only when IMDS (read now, by this machine) says exactly the wanted bare Azure region. Unreadable, AWS, or different: False (fail closed)."""
    if not wanted or not re.fullmatch(r"[a-z0-9]{2,32}", wanted):
        return False
    return read_region() == wanted


def child_environment(source):
    return {k: v for k, v in source.items() if not k.upper().startswith(("GITHUB_", "ACTIONS_", "RUNNER_", "RELAY_", "SWEEP_")) and k.upper() not in {"GH_TOKEN", "GH_ENTERPRISE_TOKEN"}}


def download(root):
    name = ASSET[0] % VERSION
    archive = root / name
    with urllib.request.urlopen("https://github.com/actions/runner/releases/download/v%s/%s" % (VERSION, name), timeout=120) as r, archive.open("wb") as out:
        shutil.copyfileobj(r, out)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != ASSET[1]:
        raise RuntimeError("Official runner download checksum mismatch")
    runner = root / "runner"
    runner.mkdir()
    with tarfile.open(archive) as package:
        package.extractall(runner, filter="data")
    return runner


def serve(runner, jit, timeout=MAX_SECONDS):
    result = []
    process = subprocess.Popen(["./run.sh", "--jitconfig", jit], cwd=runner, env=child_environment(os.environ), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")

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
        process.kill(); process.wait()
        raise RuntimeError("Runner deadline exceeded") from None
    thread.join(timeout=10)
    return result[-1] if result else "NoJob"


def run_region(answer, run_id, read_region, release, log, serve_fn=None, download_fn=None):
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
    if platform.system() != "Linux" and serve_fn is None:
        release()
        return "NotLinux"
    with tempfile.TemporaryDirectory(prefix="region-") as temp:
        runner = (download_fn or download)(Path(temp))
        outcome = (serve_fn or serve)(runner, jit)
    log("Private job " + outcome)
    return outcome
