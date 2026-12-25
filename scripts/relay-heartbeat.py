"""Host-job heartbeat for the runner relay. A small standalone process the host starts before the JIT runner.
It POSTs to the Worker at start, every 60 s, and once more at exit (stdin closed or SIGTERM/SIGINT).
Auth is the host job's GitHub OIDC token (no secrets). Region comes from Azure IMDS (2 s timeout; null if unavailable).
Every failure is a warning only: this process never fails or slows the host job, and prints no private names (the opaque id only)."""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import urllib.parse
import urllib.request
from pathlib import Path

RELAY = os.environ.get("RELAY_URL") or "https://runner-relay.ref12cf.workers.dev"
IMDS = os.environ.get("IMDS_URL") or "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
INTERVAL = float(os.environ.get("RELAY_HEARTBEAT_INTERVAL") or 60)
warned = [0]


def warn(text):
    warned[0] += 1
    if warned[0] <= 3 or warned[0] % 20 == 0:  # first few, then sparse: no log flood on a long outage
        print("::warning::relay heartbeat: " + text, flush=True)


def imds():
    """(region, vm_size) from Azure IMDS, or (None, None). Never raises."""
    try:
        req = urllib.request.Request(IMDS, headers={"Metadata": "true"})
        with urllib.request.urlopen(req, timeout=2) as r:
            c = json.load(r).get("compute", {})
        return (str(c.get("location") or "").lower() or None), (str(c.get("vmSize") or "") or None)
    except Exception:
        return None, None


def oidc_token():
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + urllib.parse.quote(RELAY, safe="")
    req = urllib.request.Request(url, headers={"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with urllib.request.urlopen(req, timeout=10) as r:
        token = json.load(r)["value"]
    print("::add-mask::" + token, flush=True)
    return token


USAGE_FILE = os.environ.get("USAGE_FILE")
sent = {}  # sub -> [requests, bytes] already reported (the proxy's file is cumulative; the Worker adds what is new)


def usage_delta():
    """New per-caller counts since the last successful beat: {sub: [requests, bytes]}. Counts only, never URLs. {} when no proxy file."""
    if not USAGE_FILE:
        return {}
    try:
        with open(USAGE_FILE) as f:
            now = json.load(f)
        out = {}
        for sub, (n, b) in now.items():
            if re.fullmatch(r"[A-Za-z0-9_.:()-]{1,64}", sub):
                o = sent.get(sub, [0, 0])
                if n > o[0] or b > o[1]:
                    out[sub] = [n - o[0], b - o[1]]
        return out
    except Exception:
        return {}


STATUS_URL = os.environ.get("TRAFFIC_URL") or "http://127.0.0.1:" + (os.environ.get("STATUS_PORT") or "8788") + "/_traffic"
peak_pending = 0  # highest in-flight seen by the proxy since the last beat that got through (a failed beat keeps it for the next)
tsent = {}  # counter -> total already reported (the proxy's counters are cumulative since it started)
COUNTERS = ("fwd", "r401", "r400", "s2xx", "s3xx", "s4xx", "s5xx", "f502", "f504", "c2u", "u2c")   # s*: upstream answers by class; f502/f504: the proxy's own forwarding errors


def traffic_delta():
    """Counts since the last successful beat, from the proxy's loopback status port: forwarded and rejected (401/400) requests started,
    bytes client-to-upstream and upstream-to-client, and the in-flight count right now. Counts only, no paths, queries or targets. None when the proxy does not answer."""
    try:
        with urllib.request.urlopen(STATUS_URL, timeout=2) as r:
            now = json.load(r)
        out = {k: max(0, int(now.get(k, 0)) - tsent.get(k, 0)) for k in COUNTERS}
        global peak_pending
        peak_pending = max(peak_pending, int(now.get("peak", 0)), int(now.get("inflight", 0)))   # an older proxy sends no peak: the sample is all there is
        out["inflight"] = max(0, peak_pending)   # the column is the peak in-flight over the beat interval, not the sample at the beat
        out["_totals"] = {k: int(now.get(k, 0)) for k in COUNTERS}
        return out
    except Exception:
        return None


def newest_version_tag(listing):
    """The newest v* release tag in a `git tag --points-at HEAD` listing (vYYYY.MM.DD-N: compared as numbers). Moving tags such as "stable" are never a release name."""
    tags = [t for t in (listing or "").split() if re.fullmatch(r"v[0-9][0-9A-Za-z._-]*", t)]
    return max(tags, key=lambda t: [int(x) for x in re.findall(r"[0-9]+", t)]) if tags else None


def build_info(root=None, run=subprocess.run, env=os.environ):
    """The release this holder runs: the tag its scripts are checked out at (CODE_REF if it is one, else the exact tag at HEAD) and the commit. Missing parts stay None."""
    root = root or str(Path(__file__).resolve().parent.parent)
    def git(*a):
        try:
            r = run(["git", "-C", root, *a], capture_output=True, text=True, timeout=5)
            return r.stdout.strip() if r.returncode == 0 else None
        except Exception:
            return None
    commit = git("rev-parse", "HEAD")
    ref = env.get("CODE_REF") or ""
    tag = ref if re.fullmatch(r"v[0-9][0-9A-Za-z._-]*", ref) else newest_version_tag(git("tag", "--points-at", "HEAD"))
    return {"release": tag or None, "commit": commit[:12] if commit and re.fullmatch(r"[0-9a-f]{7,40}", commit) else None}


BUILD = None


def beat(relay_id, region, vm_size, ended=False, reason=None):
    """One POST. Returns True on success; any failure is a warning."""
    try:
        global BUILD
        if BUILD is None:
            BUILD = build_info()
        body = {"id": relay_id, "region": region, "vm_size": vm_size, **{k: v for k, v in BUILD.items() if v}}
        delta = usage_delta()
        if delta:
            body["usage"] = delta
        tr = traffic_delta()
        if tr:
            totals = tr.pop("_totals")
            body["traffic"] = tr
        if ended:
            body.update(ended=True, reason=reason)
        req = urllib.request.Request(RELAY + "/heartbeat", data=json.dumps(body).encode(), headers={
            "Authorization": "Bearer " + oidc_token(), "Content-Type": "application/json", "User-Agent": "relay-heartbeat"})
        with urllib.request.urlopen(req, timeout=10):
            if tr:
                tsent.update(totals)
                peak_pending = 0
            for sub, (n, b) in delta.items():
                o = sent.setdefault(sub, [0, 0]); o[0] += n; o[1] += b
            return True
    except Exception as error:
        warn("%s (job unaffected)" % (("HTTP %d" % error.code) if hasattr(error, "code") else type(error).__name__))
        return False


def main():
    relay_id = os.environ.get("RELAY_ID", "")
    if not re.fullmatch(r"[0-9a-f]{24}", relay_id):
        warn("no valid relay id; heartbeat disabled")
        return 0
    stop = threading.Event()
    flush = threading.Event()   # SIGUSR1 from the host: send a beat now (at drain and just before the proxy stops, so its last counts are not lost)
    reason = ["exit"]

    def watch_stdin():  # the host writes the outcome, then closes our stdin (or dies, which closes it too)
        try:
            line = sys.stdin.readline().strip()
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", line):
                reason[0] = line
        except Exception:
            pass
        stop.set(); flush.set()

    threading.Thread(target=watch_stdin, daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, lambda *_: (stop.set(), flush.set()))
        except Exception:
            pass
    try:
        signal.signal(signal.SIGUSR1, lambda *_: flush.set())
    except Exception:
        pass
    region, vm = imds()
    tries = 0
    beat(relay_id, region, vm)
    while True:
        flush.wait(INTERVAL)
        if stop.is_set():
            break
        flush.clear()
        if region is None and tries < 3:  # IMDS may have been slow at boot; non-Azure hosts give up after a few tries
            tries += 1
            region, vm = imds()
        beat(relay_id, region, vm)
    beat(relay_id, region, vm, ended=True, reason=reason[0])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BaseException as error:  # never fail the host
        print("::warning::relay heartbeat stopped: " + type(error).__name__, flush=True)
        sys.exit(0)
