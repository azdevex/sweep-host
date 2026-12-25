"""Integration tests of the relay proxy (proxy/Program.cs): the real binary, a local upstream, signed tokens.
Needs the .NET SDK; skipped when it is not there. The proxy is built once (Debug) and run as a child process."""
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Upstream(BaseHTTPRequestHandler):
    seen = []
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        Upstream.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket()
        body = bytes(range(256)) * 40
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            a, _, e = rng[6:].partition("-")
            part = body[int(a):int(e) + 1]
            self.send_response(206)
            self.send_header("Content-Range", "bytes %s-%s/%d" % (a, e, len(body)))
            self.send_header("X-Upstream", "yes")
            self.send_header("Content-Length", str(len(part)))
            self.end_headers()
            self.wfile.write(part)
            return
        if self.path.startswith("/slow"):
            self.send_response(200); self.send_header("Content-Length", "20000"); self.end_headers()
            self.wfile.write(b"x" * 10000); self.wfile.flush(); time.sleep(1.5); self.wfile.write(b"y" * 10000)
            return
        m = re.match(r"/status/(\d{3})", self.path)
        if m:                                                   # answer with exactly that status (for the status-class counters)
            code = int(m.group(1)); msg = b"x" * 5
            self.send_response(code); self.send_header("Content-Length", "0" if code in (204, 304) else str(len(msg))); self.end_headers()
            if code not in (204, 304): self.wfile.write(msg)
            return
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def websocket(self):
        key = self.headers["Sec-WebSocket-Key"]
        self.send_response(101)
        self.send_header("Upgrade", "websocket"); self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode())
        self.end_headers(); self.wfile.flush()
        sock = self.connection
        try:
            while True:
                op, payload = read_frame(sock)
                if op == 8:
                    sock.sendall(bytes([0x88, 0])); break
                sock.sendall(bytes([0x80 | op, len(payload)]) + payload)   # server frames are unmasked
        except Exception:
            pass
        self.close_connection = True


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise EOFError
        buf += c
    return buf


def read_frame(sock):
    h = read_exact(sock, 2); op = h[0] & 15; n = h[1] & 127; masked = h[1] & 128
    mask = read_exact(sock, 4) if masked else b""
    data = read_exact(sock, n)
    if masked:
        data = bytes(x ^ mask[i % 4] for i, x in enumerate(data))
    return op, data


@unittest.skipUnless(shutil.which("dotnet"), "dotnet SDK not available")
class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        cls.priv = Ed25519PrivateKey.generate()
        pub = cls.priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cls.tmp = tempfile.mkdtemp()
        keys = Path(cls.tmp, "keys.json"); keys.write_text(json.dumps({"k1": b64(pub)}))
        out = Path(cls.tmp, "bin")
        subprocess.run(["dotnet", "build", str(ROOT / "proxy"), "-c", "Debug", "-o", str(out), "--nologo", "-v", "q"], check=True, capture_output=True, timeout=300)
        cls.up_port = free_port()
        cls.up = ThreadingHTTPServer(("127.0.0.1", cls.up_port), Upstream); cls.up.daemon_threads = True
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.port, cls.status = free_port(), free_port()
        cls.proc = subprocess.Popen(["dotnet", str(out / "relay-proxy.dll")], env={**os.environ, "PROXY_PORT": str(cls.port), "STATUS_PORT": str(cls.status), "PROXY_KEYS_FILE": str(keys)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/healthz" % cls.port, timeout=1).read(); break
            except Exception:
                time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate(); cls.up.shutdown(); shutil.rmtree(cls.tmp, ignore_errors=True)

    def token(self, sub="t", exp=None):
        payload = json.dumps({"kid": "k1", "exp": exp or int(time.time()) + 600, "sub": sub}).encode()
        return b64(payload) + "." + b64(self.priv.sign(payload))

    def target(self, path="/", query=""):
        return urllib.parse.quote("http://127.0.0.1:%d%s%s" % (self.up_port, path, query), safe="")

    def get(self, path, headers=None, token=True, status_port=False):
        h = dict(headers or {})
        if token is True:
            h["Authorization"] = "Bearer " + self.token()
        elif token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.status if status_port else self.port, path), headers=h)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, dict((k.lower(), v) for k, v in r.headers.items()), r.read()
        except urllib.error.HTTPError as e:
            return e.code, {}, e.read()

    def traffic(self):
        return json.loads(self.get("/_traffic", token=False, status_port=True)[2])

    def test_upstream_answers_are_counted_by_status_class_counts_only(self):
        keys = ("s2xx", "s3xx", "s4xx", "s5xx", "f502", "f504")
        t0 = self.traffic()
        for k in keys: self.assertIn(k, t0)
        base = "http://127.0.0.1:%d/status/" % self.up_port
        sent = [200, 200, 206, 304, 403, 404, 412, 416, 500, 503]
        for code in sent:
            self.get(self.dhd(base + str(code)))
        t1 = self.traffic()
        d = {k: t1[k] - t0[k] for k in keys}
        self.assertEqual(d, {"s2xx": 3, "s3xx": 1, "s4xx": 4, "s5xx": 2, "f502": 0, "f504": 0})
        self.assertEqual(t1["fwd"] - t0["fwd"], len(sent))
        self.assertNotIn("/status", json.dumps(t1))            # no paths in the counters

    def test_forwarder_errors_are_counted_apart_from_upstream_5xx(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); dead = s.getsockname()[1]; s.close()     # nothing listens: the forwarder answers 502 itself
        t0 = self.traffic()
        st, _, _ = self.get(self.dhd("http://127.0.0.1:%d/x" % dead))
        t1 = self.traffic()
        self.assertEqual(st, 502)
        self.assertEqual((t1["f502"] - t0["f502"], t1["s5xx"] - t0["s5xx"], t1["s4xx"] - t0["s4xx"]), (1, 0, 0))
        self.assertEqual(t1["r401"], t0["r401"]); self.assertEqual(t1["r400"], t0["r400"])

    def test_v_route_no_token_401_is_rej_401_and_an_upstream_401_is_an_upstream_4xx(self):
        t0 = self.traffic()
        up = "http://127.0.0.1:%d/status/401" % self.up_port
        self.assertEqual(self.get("/v/" + up, token=False)[0], 401)           # ours: no token (what the echo check sent)
        self.assertEqual(self.get("/v/" + up)[0], 401)                        # the upstream's own 401 passes through
        t1 = self.traffic()
        d = {k: t1[k] - t0[k] for k in ("r401", "fwd", "s4xx")}
        self.assertEqual(d, {"r401": 1, "fwd": 1, "s4xx": 1})                 # one of each, not mixed

    def test_rejected_requests_are_not_counted_as_upstream_answers(self):
        t0 = self.traffic()
        self.get("/p/" + urllib.parse.quote("http://127.0.0.1:%d/status/200" % self.up_port, safe=""), token=False)   # 401
        self.get("/p/" + urllib.parse.quote("ftp://x/y", safe=""))                                                    # 400
        t1 = self.traffic()
        self.assertEqual([t1[k] - t0[k] for k in ("s2xx", "s4xx", "s5xx", "f502", "r401", "r400")], [0, 0, 0, 0, 1, 1])

    def test_bad_or_missing_token_is_401_and_nothing_is_forwarded(self):
        Upstream.seen.clear()
        self.assertEqual(self.get("/p/" + self.target(), token=False)[0], 401)
        self.assertEqual(self.get("/p/" + self.target(), token="a.b")[0], 401)
        self.assertEqual(self.get("/p/" + self.target(), token=self.token(exp=1))[0], 401)
        self.assertEqual(Upstream.seen, [])

    def test_unusable_target_is_400(self):
        self.assertEqual(self.get("/p/" + urllib.parse.quote("ftp://x/y", safe=""))[0], 400)
        self.assertEqual(self.get("/p/not-a-url")[0], 400)

    def test_ranged_get_keeps_headers_and_drops_host_authorization_and_relay_sig(self):
        Upstream.seen.clear()
        st, h, body = self.get("/p/" + self.target("/file", "?a=1") + "?relay_sig=" + self.token("q"), {"Range": "bytes=10-19", "X-Custom": "kept", "Accept": "text/x"}, token=False)
        self.assertEqual((st, body), (206, bytes(range(10, 20))))
        self.assertEqual(h.get("content-range"), "bytes 10-19/10240"); self.assertEqual(h.get("x-upstream"), "yes")
        s = Upstream.seen[-1]
        self.assertEqual(s["path"], "/file?a=1")                          # relay_sig is gone, the other query stays
        self.assertEqual(s["headers"].get("range"), "bytes=10-19"); self.assertEqual(s["headers"].get("x-custom"), "kept")
        self.assertNotIn("authorization", s["headers"])
        self.assertEqual(s["headers"]["host"], "127.0.0.1:%d" % self.up_port)   # the target's own host, not the tunnel's
        Upstream.seen.clear()
        self.get("/p/" + self.target("/file"), {"Host": "evil.example"})
        self.assertEqual(Upstream.seen[-1]["headers"]["host"], "127.0.0.1:%d" % self.up_port)
        self.assertNotIn("authorization", Upstream.seen[-1]["headers"])

    def dhd(self, url, extra=""):
        """Exactly what dh-deghost sends: /p/ + encodeURIComponent(full storage URL incl. SAS query)."""
        return "/p/" + urllib.parse.quote(url, safe="-_.!~*'()") + extra       # JS encodeURIComponent leaves A-Za-z0-9 - _ . ! ~ * ' ( )

    def test_target_query_passes_through_byte_for_byte(self):
        base = "http://127.0.0.1:%d/c/blob.bin" % self.up_port
        sas = "sv=2023-11-03&se=2026-12-24T23%3A00%3A00Z&sr=b&sp=rt&sig=ab%2Bcd%2Fef%3D"
        for q in ["comp=tags&" + sas, sas + "&comp=tags", "comp=tags", sas + "&x=a%26b%3Dc&y=%2520"]:
            Upstream.seen.clear()
            st, _, _ = self.get(self.dhd(base + "?" + q))
            self.assertEqual(st, 200, q)
            self.assertEqual(Upstream.seen[-1]["path"], "/c/blob.bin?" + q, "query changed in transit")

    def test_target_path_is_decoded_exactly_once(self):
        Upstream.seen.clear()
        self.get(self.dhd("http://127.0.0.1:%d/a%%2Fb/c%%2Bd%%20e%%25f/g.bin?z=1" % self.up_port))
        self.assertEqual(Upstream.seen[-1]["path"], "/a%2Fb/c%2Bd%20e%25f/g.bin?z=1")      # the target's own escapes survive

    def test_relay_sig_is_removed_and_the_targets_own_query_is_kept_intact(self):
        base = "http://127.0.0.1:%d/c/b" % self.up_port
        for extra in ["?relay_sig=" + self.token("q"), "?a=1&relay_sig=" + self.token("q") + "&b=2"]:
            Upstream.seen.clear()
            self.get(self.dhd(base + "?comp=tags&sig=ab%2Bcd%3D", extra), token=False if "relay_sig" in extra else True)
            seen = Upstream.seen[-1]["path"]
            self.assertTrue(seen.startswith("/c/b?comp=tags&sig=ab%2Bcd%3D"), seen)
            self.assertNotIn("relay_sig", seen)
        self.assertEqual(Upstream.seen[-1]["path"], "/c/b?comp=tags&sig=ab%2Bcd%3D&a=1&b=2")

    # ---- /v/: the verbatim route (raw target, prefix cut by substring, nothing decoded, re-encoded or parsed) ----
    def raw(self, rt, token=True, headers=None):
        """GET with the request target sent exactly as given (http.client does not touch it)."""
        import http.client
        h = dict(headers or {})
        if token is True: h["Authorization"] = "Bearer " + self.token()
        elif token: h["Authorization"] = "Bearer " + token
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20); c.request("GET", rt, headers=h)
        r = c.getresponse(); b = r.read(); c.close(); return r.status, b

    def upurl(self, rest):
        return "http://127.0.0.1:%d%s" % (self.up_port, rest)

    def test_v_forwards_path_and_query_byte_for_byte(self):
        long_sas = "sv=2023-11-03&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2026-12-24T23%3A00%3A00Z&st=2026-12-24T10%3A00%3A00Z&spr=https&sig=" + "aB%2Bc%2Fd%3De%26f+g%20h" * 40
        for rest in ["/c/blob.bin?comp=tags&sv=2023-11-03&sig=ab%2Bcd%2Fef%3D",
                     "/c/blob.bin?sv=2023-11-03&sig=ab%2Bcd%2Fef%3D&comp=tags",
                     "/c/blob.bin?a=%2B&b=%2F&c=%3D&d=%26&e=+&f=%20&g=%2520&h=%25",
                     "/a%20b+c/d%2Fe/f%2Bg.bin?x=1", "/c/blob.bin?" + long_sas, "/c/blob.bin?comp=", "/c/blob.bin?%7E%7e", "/c//d/./e", "/c/blob.bin?a=1&&b=2&"]:
            Upstream.seen.clear()
            st, _ = self.raw("/v/" + self.upurl(rest))
            self.assertEqual(st, 200, rest)
            self.assertEqual(Upstream.seen[-1]["path"], rest, "changed in transit")

    def test_v_token_header_or_last_param_suffix_only(self):
        t = self.token(); base = self.upurl("/c/b?comp=tags&sig=ab%2Bcd%3D")
        Upstream.seen.clear()
        self.assertEqual(self.raw("/v/" + base + "&relay_sig=" + t, token=False)[0], 200)
        self.assertEqual(Upstream.seen[-1]["path"], "/c/b?comp=tags&sig=ab%2Bcd%3D", "suffix cut by substring, nothing else touched")
        self.assertEqual(self.raw("/v/" + self.upurl("/c/b") + "?relay_sig=" + t, token=False)[0], 200)
        self.assertEqual(Upstream.seen[-1]["path"], "/c/b")
        self.assertEqual(self.raw("/v/" + base + "&relay_sig=" + t + "&x=1", token=False)[0], 401, "not the last parameter: not a token")
        self.assertEqual(self.raw("/v/" + base, token=False)[0], 401)
        self.assertEqual(self.raw("/v/" + base, token="a.b")[0], 401)
        self.assertEqual(self.raw("/v/" + base, token=self.token(exp=1))[0], 401)
        Upstream.seen.clear(); self.raw("/v/" + base + "&relay_sig=" + t, token=self.token())          # header wins; the suffix is still cut
        self.assertEqual(Upstream.seen[-1]["path"], "/c/b?comp=tags&sig=ab%2Bcd%3D")

    def test_v_bad_targets_are_400_and_counted(self):
        r0 = self.traffic()["r400"]
        for rt in ["/v/", "/v//x", "/v/?a=1"]:
            self.assertEqual(self.raw(rt)[0], 400, rt)
        self.assertEqual(self.traffic()["r400"], r0 + 3)

    def test_v_counts_traffic_and_usage_and_p_still_works(self):
        t0 = self.traffic(); self.raw("/v/" + self.upurl("/c/b?x=1"))
        t1 = self.traffic(); self.assertEqual(t1["fwd"], t0["fwd"] + 1); self.assertGreaterEqual(t1["u2c"], t0["u2c"] + 10240)
        Upstream.seen.clear(); self.assertEqual(self.get("/p/" + self.target("/c/b", "?x=1"))[0], 200)       # the old route is unchanged
        self.assertEqual(Upstream.seen[-1]["path"], "/c/b?x=1")

    def test_post_body_streams_to_upstream(self):
        req = urllib.request.Request("http://127.0.0.1:%d/p/%s" % (self.port, self.target("/echo")), data=b"hello body", method="POST", headers={"Authorization": "Bearer " + self.token()})
        with urllib.request.urlopen(req, timeout=20) as r:
            self.assertEqual(r.read(), b"hello body")

    def test_counters_split_forwarded_from_rejected_and_count_bytes(self):
        a = self.traffic()
        self.get("/p/" + self.target("/file")); self.get("/p/" + self.target("/file"), token=False); self.get("/p/not-a-url")
        b = self.traffic()
        self.assertEqual((b["fwd"] - a["fwd"], b["r401"] - a["r401"], b["r400"] - a["r400"]), (1, 1, 1))
        self.assertGreaterEqual(b["u2c"] - a["u2c"], 10240)
        self.assertEqual(b["inflight"], 0)

    def test_in_flight_counts_a_slow_response_until_it_is_fully_written(self):
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.get("/p/" + self.target("/slow")))); t.start()
        time.sleep(0.7)
        self.assertEqual(self.traffic()["inflight"], 1)
        t.join(10)
        self.assertEqual(len(out["r"][2]), 20000); self.assertEqual(self.traffic()["inflight"], 0)

    def test_peak_in_flight_is_the_highest_since_the_last_read_and_resets_at_each_read(self):
        self.traffic()                                                         # a read starts a fresh interval
        ts = [threading.Thread(target=lambda: self.get("/p/" + self.target("/slow"))) for _ in range(6)]
        for t in ts: t.start()
        time.sleep(0.4)
        for t in ts: t.join(10)
        a = self.traffic()
        self.assertEqual(a["inflight"], 0)                                     # all done at the read: the sample alone would say 0
        self.assertEqual(a["peak"], 6)
        self.assertEqual(self.traffic()["peak"], 0)                            # reset by the read, nothing in flight since
        t = threading.Thread(target=lambda: self.get("/p/" + self.target("/slow"))); t.start(); time.sleep(0.3)
        self.traffic()                                                         # one request open across the read
        t.join(10)
        self.assertLessEqual(self.traffic()["peak"], 1)

    def test_websocket_echo_through_the_proxy_counted_while_open(self):
        before = self.traffic()
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(("GET /p/%s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (self.target("/ws"), self.token(), key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        self.assertIn(b"101", head.split(b"\r\n")[0])
        mask = os.urandom(4); msg = b"ping through the tunnel"
        s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(msg)))
        op, echoed = read_frame(s)
        self.assertEqual((op, echoed), (1, msg))
        open_now = self.traffic()
        self.assertEqual(open_now["inflight"], 1)                                 # the open socket is in flight
        self.assertGreaterEqual(open_now["c2u"] - before["c2u"], len(msg))        # its bytes count while it is open
        self.assertGreaterEqual(open_now["u2c"] - before["u2c"], len(msg))
        s.sendall(bytes([0x88, 0x80]) + mask)                                      # close frame
        try:
            read_frame(s)
        except Exception:
            pass
        s.close()
        for _ in range(50):
            if self.traffic()["inflight"] == 0:
                break
            time.sleep(0.1)
        self.assertEqual(self.traffic()["inflight"], 0)


    def test_v_websocket_upgrade_with_ws_scheme_and_suffix_token(self):
        before = self.traffic()
        s = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(("GET /v/%s HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % ("ws://127.0.0.1:%d/ws?a=%%2B&relay_sig=%s" % (self.up_port, self.token()), key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        self.assertIn(b"101", head.split(b"\r\n")[0])
        mask = os.urandom(4); msg = b"ping through the tunnel"
        s.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(msg)))
        op, echoed = read_frame(s)
        self.assertEqual((op, echoed), (1, msg))
        open_now = self.traffic()
        self.assertEqual(open_now["inflight"], 1)                                 # the open socket is in flight
        self.assertGreaterEqual(open_now["c2u"] - before["c2u"], len(msg))        # its bytes count while it is open
        self.assertGreaterEqual(open_now["u2c"] - before["u2c"], len(msg))
        s.sendall(bytes([0x88, 0x80]) + mask)                                      # close frame
        try:
            read_frame(s)
        except Exception:
            pass
        s.close()
        for _ in range(50):
            if self.traffic()["inflight"] == 0:
                break
            time.sleep(0.1)
        self.assertEqual(self.traffic()["inflight"], 0)



if __name__ == "__main__":
    unittest.main()

