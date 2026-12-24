"""One sweep host job: report the Azure region of this hosted runner to the relay Worker, hold it while the Worker wants it.
No credential is stored: the Worker authenticates this run by its OIDC token. Public logs: fixed messages, the opaque id and the region only."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

RELAY = "https://runner-relay.ref12cf.workers.dev"
IMDS = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
POLL_SECONDS = 20
MAX_SECONDS = 350 * 60
MAX_POLL_FAILURES = 9
DRAIN_SECONDS = 10
METRICS_PORT = "20241"


def log(text):
    print(text, flush=True)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as out:
            out.write(text + "\n")


def imds_region():
    """Azure region bare (eastus2); AWS runners as aws:<region> (aws:us-east-1); None when neither answers."""
    try:
        req = urllib.request.Request(IMDS, headers={"Metadata": "true"})
        with urllib.request.urlopen(req, timeout=2) as r:
            loc = str(json.load(r).get("compute", {}).get("location") or "").lower()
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


def hold(hid, ask=post, sleep=time.sleep, clock=time.monotonic, ready=False):
    """Poll until the Worker says end. Returns the outcome word. Network trouble is tolerated for a while, then we let go.
    ready=True (a successor that is fully up): every poll says so, the first one at once, so the Worker moves the slot's routing to this holder and drains the old one."""
    deadline = clock() + MAX_SECONDS
    failures = 0
    first = ready
    while clock() < deadline:
        if not first:
            sleep(POLL_SECONDS)
        first = False
        try:
            answer = ask("/sweep/poll", {"hid": hid, "ready": True} if ready else {"hid": hid})
            failures = 0
        except Exception:
            failures += 1
            if failures >= MAX_POLL_FAILURES:
                return "Lost"
            continue
        if answer.get("action") != "hold":
            return "Ended"
    return "Deadline"


def claim(body, ask=post, sleep=time.sleep):
    """Ask the Worker. Returns its answer {hold, more, hid}; a refusal (or no answer) ends the chain."""
    for attempt in range(4):
        try:
            answer = ask("/sweep/claim", body)
            return {"hold": bool(answer.get("hold")), "more": bool(answer.get("more")), "hid": answer.get("hid"), "tunnel": answer.get("tunnel"), "successor": bool(answer.get("successor"))}
        except urllib.error.HTTPError as error:
            if error.code in (401, 403, 404, 409):
                return {"hold": False, "more": False, "hid": None, "tunnel": None, "successor": False}
        except Exception:
            pass
        sleep(5 * (attempt + 1))
    return {"hold": False, "more": False, "hid": None, "tunnel": None, "successor": False}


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


def start_tunnel(info, repo=os.environ.get("CENTRAL_REPO", "azdevex/sweep-host")):
    """Proxy (release binary) + cloudflared with the connector token. Returns the processes to stop later; any failure only means no tunnel."""
    procs = []
    try:
        work = Path(os.environ.get("RUNNER_TEMP", "/tmp"))
        subprocess.run(["sh", str(Path(__file__).with_name("fetch-proxy.sh")), repo, str(work / "relay-proxy")], check=True, timeout=120)
        subprocess.run(["curl", "-fsSL", "-o", str(work / "cloudflared"), "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"], check=True, timeout=120)
        os.chmod(work / "cloudflared", 0o755)
        keys = work / "proxy-keys.json"; keys.write_text(json.dumps(fetch_keys()))
        procs.append(subprocess.Popen([str(work / "relay-proxy")], env={**os.environ, "PROXY_PORT": "8787", "PROXY_KEYS_FILE": str(keys), "USAGE_FILE": str(work / "usage.json")}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        print("::add-mask::" + info["token"], flush=True)
        procs.append(subprocess.Popen([str(work / "cloudflared"), "tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:" + METRICS_PORT, "run", "--token", info["token"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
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


def main():
    run, thread, link = os.environ.get("SWEEP_RUN", ""), os.environ.get("SWEEP_THREAD", ""), os.environ.get("SWEEP_LINK", "")
    if not re.fullmatch(r"[0-9a-f]{24}", run) or not thread.isdigit() or not link.isdigit():
        raise ValueError("bad inputs")
    region = imds_region()
    log("Sweep " + run + " thread " + thread + " link " + link + " region " + (region or "unknown"))
    answer = claim({"id": run, "thread": int(thread), "link": int(link), "region": region})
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
        outcome = hold(hid, ready=ready)
        log("Hold over: " + outcome)
        if outcome == "Ended" and tunnel:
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
