"""One sweep host job: report the Azure region of this hosted runner to the relay Worker, hold it while the Worker wants it.
No credential is stored: the Worker authenticates this run by its OIDC token. Public logs: fixed messages, the opaque id and the region only."""
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

RELAY = "https://runner-relay.ref12cf.workers.dev"
IMDS = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
POLL_SECONDS = 20
MAX_SECONDS = 350 * 60
MAX_POLL_FAILURES = 9
DRAIN_SECONDS = 10
METRICS_PORT = "20241"
STATUS_PORT = "8788"             # the proxy's loopback-only status port (/_inflight)
DEFER_SECONDS = 45 * 60          # a sole connector keeps serving this long past its hold mark before it drains anyway
DEFER_CHECK_SECONDS = 5 * 60     # ... and looks for a connected successor this often
CLOUDFLARED_GRACE = "120s"       # cloudflared --grace-period: it unregisters at SIGTERM and finishes its requests for up to this long
CLOUDFLARED_WAIT = 125           # wait for cloudflared to exit (its grace period plus a margin)
INFLIGHT_WAIT = 120              # then for the proxy to have no request in flight (cap)
DRAIN_BOUND = 240                # the whole drain (SIGTERM to exit) ends after grace + 2 min whatever is left
JOB_MARGIN = 300                 # a sole connector stops deferring this long before the job loop gives up


def log(text):
    print(text, flush=True)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(text + "\n")


_IMDS_LAST = {}


def imds_region():
    """Azure region bare (eastus2); AWS runners as aws:<region> (aws:us-east-1); None when neither answers. The Azure answer is kept for the CPU profile (vmSize)."""
    try:
        req = urllib.request.Request(IMDS, headers={"Metadata": "true"})
        with urllib.request.urlopen(req, timeout=2) as r:
            answer = json.load(r)
            _IMDS_LAST["answer"] = answer
            loc = str(answer.get("compute", {}).get("location") or "").lower()
            if loc:
                return loc
    except Exception:
        pass
    try:
        base = "http://169.254.169.254/latest/"
        tok = urllib.request.urlopen(urllib.request.Request(base + "api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=2).read().decode()
        with urllib.request.urlopen(urllib.request.Request(base + "meta-data/placement/region", headers={"X-aws-ec2-metadata-token": tok}), timeout=2) as r:
            reg = r.read().decode().strip().lower()
        return "aws:" + reg if re.fullmatch(r"[a-z0-9-]{2,32}", reg) else None
    except Exception:
        return None


def oidc_token():
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + urllib.parse.quote(RELAY, safe="")
    req = urllib.request.Request(url, headers={"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with urllib.request.urlopen(req, timeout=15) as r:
        token = json.load(r)["value"]
    print("::add-mask::" + token, flush=True)
    return token


def post(path, body):
    req = urllib.request.Request(RELAY + path, data=json.dumps(body).encode(), headers={
        "Authorization": "Bearer " + oidc_token(), "Content-Type": "application/json", "User-Agent": "sweep-host"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def hold(hid, ask=post, sleep=time.sleep, clock=time.monotonic, ready=False, until=None, drain=None, now=time.time):
    """Poll until the Worker says end. Returns the outcome word. Network trouble is tolerated for a while, then we let go.
    ready=True (a successor that is fully up): every poll says so, the first one at once, so the Worker moves the slot's routing to this holder.
    until (epoch ms of the max hold, from the claim answer) switches on the self-ending protocol: at that mark the holder calls drain(end) when the Worker reports a connected peer
    (end "hold done"); a sole connector keeps serving and looks again every DEFER_CHECK_SECONDS, and after DEFER_SECONDS drains anyway (end "drained without successor").
    When the relay says the org's schedule is off (answer "schedule": false) no successor can come, so the sole connector drains at the mark. The deferral also ends before the loop's own limit."""
    deadline = clock() + MAX_SECONDS
    mark = clock() + max(0.0, until / 1000.0 - now()) if until is not None and drain else None
    next_check = mark
    limit = None if mark is None else min(mark + DEFER_SECONDS, deadline - JOB_MARGIN)
    failures = 0
    first = ready
    while clock() < deadline:
        if not first:
            sleep(POLL_SECONDS)
        first = False
        body = {"hid": hid}
        if ready:
            body["ready"] = True
        if until is not None:
            body["v"] = 2
        try:
            answer = ask("/sweep/poll", body)
            failures = 0
        except Exception:
            failures += 1
            if failures >= MAX_POLL_FAILURES:
                return "Lost"
            continue
        if answer.get("action") != "hold":
            return "Ended"
        if mark is not None and clock() >= next_check:
            if answer.get("peers", 0) > 0:
                return drain("hold done")
            if answer.get("schedule") is False or clock() >= limit:
                return drain("drained without successor")
            log("Hold mark reached and no other connector: serving on")
            next_check = clock() + DEFER_CHECK_SECONDS
    return "Deadline"


def inflight(url="http://127.0.0.1:" + STATUS_PORT + "/_inflight"):
    """Requests the proxy has in flight right now; None when it cannot be read."""
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return int(r.read().decode().strip())
    except Exception:
        return None


def drain_node(hid, procs, end, ask=post, sleep=time.sleep, clock=time.monotonic, count=inflight, flush=lambda: None):
    """Leave the slot gracefully: mark draining on the relay, SIGTERM cloudflared (it unregisters its connections, so Cloudflare sends new requests to the other connector,
    and finishes the requests it has), wait for it to exit, wait for the proxy's in-flight count to reach 0 (cap), stop the proxy, close the hold."""
    def poll(extra):
        try:
            return ask("/sweep/poll", {"hid": hid, "v": 2, **extra})
        except Exception:
            return {}
    last = [clock()]

    def keep():                                  # the relay must keep hearing from us through the drain
        if clock() - last[0] >= POLL_SECONDS:
            poll({}); last[0] = clock()
    n0 = count()
    poll({"drain": True, "inflight": n0})
    flush()                                      # report what the proxy has served so far
    log("Drain: marked draining (" + end + "), in-flight " + str(n0 if n0 is not None else "unknown"))
    cf = procs[1] if len(procs) > 1 else None
    start = clock()
    if cf is not None:
        t0 = clock()
        try:
            cf.send_signal(signal.SIGTERM)
        except Exception:
            pass
        while cf.poll() is None and clock() - t0 < min(CLOUDFLARED_WAIT, DRAIN_BOUND):
            sleep(2); keep()
        log("Drain: cloudflared " + ("exited" if cf.poll() is not None else "still running, killed") + " after " + str(int(clock() - t0)) + " s")
        if cf.poll() is None:
            cf.kill()
    t0 = clock(); n = count()
    while n and clock() - t0 < INFLIGHT_WAIT and clock() - start < DRAIN_BOUND:
        sleep(1); keep(); n = count()
    log("Drain: in-flight requests at exit: " + str(n if n is not None else "unknown") + " after " + str(int(clock() - t0)) + " s")
    flush()                                      # last counts, before the proxy (their source) stops
    if procs:
        try:
            procs[0].terminate(); procs[0].wait(timeout=10)
        except Exception:
            pass
    poll({"done": True, "end": end, "inflight": n})
    return "Drained"


def claim(body, ask=post, sleep=time.sleep):
    """Ask the Worker. Returns its answer {hold, more, hid}; a refusal (or no answer) ends the chain."""
    for attempt in range(4):
        try:
            answer = ask("/sweep/claim", body)
            got = {"hold": bool(answer.get("hold")), "more": bool(answer.get("more")), "hid": answer.get("hid"), "tunnel": answer.get("tunnel"), "successor": bool(answer.get("successor")), "until": answer.get("until")}
            if answer.get("claim"):   # a region finder won the request: the runner config and the region it is for
                got.update({"claim": True, "region": answer.get("region"), "jit": answer.get("jit"), "os": answer.get("os")})   # os: the OS the job needs; region_run checks this machine against it
            return got
        except urllib.error.HTTPError as error:
            if error.code in (401, 403, 404, 409):
                return {"hold": False, "more": False, "hid": None, "tunnel": None, "successor": False, "until": None}
        except Exception:
            pass
        sleep(5 * (attempt + 1))
    return {"hold": False, "more": False, "hid": None, "tunnel": None, "successor": False, "until": None}


def _status(url):
    try:
        return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "sweep-host"}), timeout=5).status
    except urllib.error.HTTPError as error:
        return error.code


def tunnel_ready(tries=45, sleep=time.sleep, status=_status):
    """This node is a working connector: the local proxy refuses an unsigned request (401) and cloudflared reports a live connection to the edge (/ready 200).
    Checked locally on purpose: the public name may still be answered by the old holder's connector."""
    for _ in range(tries):
        try:
            if status("http://127.0.0.1:8787/p/x") == 401 and status("http://127.0.0.1:" + METRICS_PORT + "/ready") == 200:
                return True
        except Exception:
            pass
        sleep(2)
    return False


def fetch_keys(url="https://runner-relay.ref12cf.workers.dev/sts/keys"):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "sweep-host"}), timeout=15) as r:
        return json.load(r)["keys"]


def release_pin():
    """The release tag (vYYYY.MM.DD-N) the scripts were checked out at, or "" (a branch, or only the moving stable tag). The workflow files may be older than the code, so read it from git."""
    try:
        out = subprocess.run(["git", "tag", "--points-at", "HEAD"], cwd=str(Path(__file__).parent), capture_output=True, text=True, timeout=10).stdout.split()
        tags = sorted(t for t in out if re.fullmatch(r"v[0-9][A-Za-z0-9._-]{0,40}", t))
        return tags[-1] if tags else ""
    except Exception:
        return ""


def start_tunnel(info, repo=os.environ.get("CENTRAL_REPO", "azdevex/sweep-host")):
    """Proxy (release binary) + cloudflared with the connector token. Returns the processes to stop later; any failure only means no tunnel."""
    procs = []
    try:
        work = Path(os.environ.get("RUNNER_TEMP", "/tmp"))
        pin = release_pin()   # scripts checked out at a release tag (a proving sweep) pin the proxy to that release; otherwise the release stable points at
        subprocess.run(["sh", str(Path(__file__).with_name("fetch-proxy.sh")), repo, str(work / "relay-proxy")] + ([pin] if re.fullmatch(r"v[0-9][A-Za-z0-9._-]{0,40}", pin) else []), check=True, timeout=120)
        subprocess.run(["curl", "-fsSL", "-o", str(work / "cloudflared"), "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"], check=True, timeout=120)
        os.chmod(work / "cloudflared", 0o755)
        keys = work / "proxy-keys.json"; keys.write_text(json.dumps(fetch_keys()))
        procs.append(subprocess.Popen([str(work / "relay-proxy")], env={**os.environ, "PROXY_PORT": "8787", "PROXY_KEYS_FILE": str(keys), "USAGE_FILE": str(work / "usage.json")}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        print("::add-mask::" + info["token"], flush=True)
        procs.append(subprocess.Popen([str(work / "cloudflared"), "tunnel", "--no-autoupdate", "--grace-period", CLOUDFLARED_GRACE, "--metrics", "127.0.0.1:" + METRICS_PORT, "run", "--token", info["token"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        log("Tunnel up: " + info["host"])
    except Exception as error:
        log("Tunnel not started: " + type(error).__name__)
        stop_tunnel(procs); procs = []
    return procs


def stop_tunnel(procs):
    for p in procs:
        try:
            p.terminate(); p.wait(timeout=10)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def start_heartbeat(hid):
    try:
        return subprocess.Popen([sys.executable, str(Path(__file__).with_name("relay-heartbeat.py"))], stdin=subprocess.PIPE, text=True, env={**os.environ, "RELAY_ID": hid, "USAGE_FILE": str(Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "usage.json")})
    except Exception:
        print("::warning::heartbeat could not start (job unaffected)", flush=True)
        return None


def flush_heartbeat(process, sleep=time.sleep):
    """Ask the heartbeat to beat now (SIGUSR1) and give it a moment to send, while the proxy it reads is still up."""
    if process is None or not hasattr(signal, "SIGUSR1"):
        return
    try:
        process.send_signal(signal.SIGUSR1)
        sleep(4)
    except Exception:
        pass


def stop_heartbeat(process, outcome):
    if process is None:
        return
    try:
        process.stdin.write(re.sub(r"[^A-Za-z0-9_.-]", "", outcome)[:32] + "\n")
        process.stdin.close()
        process.wait(timeout=15)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


def set_output(more):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write("hasmorejobs=" + ("true" if more else "false") + "\n")


def this_os():
    """The OS this link really runs on (the relay refuses a claim whose OS differs from the job's): linux | windows | macos."""
    return {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")


def region_claim(run, answer, seen_region):
    """Won a region request. Never trust the relay's word or our earlier read: region_run re-reads IMDS itself before the runner starts (mismatch: config released, nothing runs)."""
    import region_run
    set_output(False)
    outcome = region_run.run_region(answer, run, imds_region, lambda: post("/sweep/claim", {"id": run, "release": True}), log)
    return 0 if outcome in ("Succeeded", "RegionMismatch", "WrongOs") else 1


def cpu_block():
    """The CPU profile for the claim body. Never raises and never waits: no profile is better than a slow or failed link."""
    try:
        import cpu_profile
        return cpu_profile.profile(_IMDS_LAST.get("answer"))
    except Exception:
        return {}


def main():
    run, thread, link = os.environ.get("SWEEP_RUN", ""), os.environ.get("SWEEP_THREAD", ""), os.environ.get("SWEEP_LINK", "")
    if not re.fullmatch(r"[0-9a-f]{24}", run) or not thread.isdigit() or not link.isdigit():
        raise ValueError("bad inputs")
    region = imds_region()
    log("Sweep " + run + " thread " + thread + " link " + link + " region " + (region or "unknown"))
    body = {"id": run, "thread": int(thread), "link": int(link), "region": region, "v": 2, "os": this_os()}
    cpu = cpu_block()
    if cpu:
        body["cpu"] = cpu   # CPU profile for the relay's statistics: logging only, nothing decides on it
    answer = claim(body)
    if answer.get("claim"):
        return region_claim(run, answer, region)
    set_output(answer["more"] and not answer["hold"])   # a miss goes on to the next link; a held region or a refusal ends the chain
    if not answer["hold"]:
        log("Region not wanted: " + ("next link" if answer["more"] else "chain ends"))
        return 0
    hid = answer["hid"]
    heartbeat, outcome = start_heartbeat(hid) if hid else None, "Error"
    tunnel = start_tunnel(answer["tunnel"]) if answer.get("tunnel") else []
    try:
        ready = False
        if answer["successor"]:
            # a successor reports ready only when it is fully up: heartbeat, and when tunnels are on the proxy and its connector on the slot's tunnel (it joins as a second connector)
            if answer.get("tunnel") and not (tunnel and tunnel_ready()):
                log("Successor not ready: tunnel did not come up; leaving the old holder in place")
                outcome = "NotReady"
                return 0
            ready = True
            log("Successor up: reporting ready")
        log("Region wanted: holding" + (" (successor)" if answer["successor"] else ""))
        outcome = hold(hid, ready=ready, until=answer.get("until"), drain=lambda end: drain_node(hid, tunnel, end, flush=lambda: flush_heartbeat(heartbeat)))
        log("Hold over: " + outcome)
        if outcome == "Ended" and tunnel:   # the relay ended us (stopped, or a legacy handover)
            time.sleep(DRAIN_SECONDS)   # drain: let requests already in flight finish before the proxy goes
        return 0
    finally:
        stop_tunnel(tunnel)
        stop_heartbeat(heartbeat, outcome)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        log("Sweep failed: " + type(error).__name__)
        sys.exit(1)
