import importlib.util, json, os, tempfile, unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("hb", Path(__file__).parent.parent / "scripts" / "relay-heartbeat.py")
hb = importlib.util.module_from_spec(spec); spec.loader.exec_module(hb)


class UsageDelta(unittest.TestCase):
    def test_reports_only_what_is_new_and_drops_odd_names(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "u.json"; hb.USAGE_FILE = str(f); hb.sent.clear()
            f.write_text(json.dumps({"dh-deghost": [3, 3000], "bad sub/x": [1, 1]}))
            self.assertEqual(hb.usage_delta(), {"dh-deghost": [3, 3000]})
            hb.sent["dh-deghost"] = [3, 3000]                 # what a successful beat records
            self.assertEqual(hb.usage_delta(), {})
            f.write_text(json.dumps({"dh-deghost": [5, 4500]}))
            self.assertEqual(hb.usage_delta(), {"dh-deghost": [2, 1500]})

    def test_no_file_means_no_usage(self):
        hb.USAGE_FILE = "/nonexistent/u.json"; hb.sent.clear()
        self.assertEqual(hb.usage_delta(), {})
        hb.USAGE_FILE = None
        self.assertEqual(hb.usage_delta(), {})


class TrafficDelta(unittest.TestCase):
    def serve(self, payloads):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                body = json.dumps(payloads.pop(0) if len(payloads) > 1 else payloads[0]).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        s = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
        hb.STATUS_URL = "http://127.0.0.1:%d/_traffic" % s.server_port
        return s

    def test_reports_the_difference_since_the_last_good_beat_and_in_flight_now(self):
        hb.tsent.clear()
        s = self.serve([{"fwd": 10, "r401": 2, "r400": 1, "c2u": 500, "u2c": 9000, "inflight": 3}, {"fwd": 14, "r401": 2, "r400": 1, "c2u": 700, "u2c": 9900, "inflight": 0}])
        d1 = hb.traffic_delta(); t1 = d1.pop("_totals")
        z = {k: 0 for k in ("s2xx", "s3xx", "s4xx", "s5xx", "f502", "f504")}
        self.assertEqual(d1, {"fwd": 10, "r401": 2, "r400": 1, "c2u": 500, "u2c": 9000, "inflight": 3, **z})
        hb.tsent.update(t1); hb.peak_pending = 0               # the beat succeeded: totals recorded, peak reset
        d2 = hb.traffic_delta(); d2.pop("_totals")
        self.assertEqual(d2, {"fwd": 4, "r401": 0, "r400": 0, "c2u": 200, "u2c": 900, "inflight": 0, **z})
        s.shutdown()

    def test_status_classes_are_reported_as_differences_and_carried_over_a_failed_beat(self):
        hb.tsent.clear()
        a = {"fwd": 9, "r401": 0, "r400": 0, "s2xx": 5, "s3xx": 0, "s4xx": 3, "s5xx": 1, "f502": 0, "f504": 0, "c2u": 0, "u2c": 0, "inflight": 0}
        b = {**a, "fwd": 14, "s2xx": 8, "s4xx": 5, "s5xx": 2, "f502": 1, "f504": 1}
        s = self.serve([a, b, b])
        d1 = hb.traffic_delta(); t1 = d1.pop("_totals")
        self.assertEqual([d1[k] for k in ("s2xx", "s3xx", "s4xx", "s5xx", "f502", "f504")], [5, 0, 3, 1, 0, 0])
        hb.tsent.update(t1)
        d2 = hb.traffic_delta(); d2.pop("_totals")
        self.assertEqual([d2[k] for k in ("s2xx", "s3xx", "s4xx", "s5xx", "f502", "f504")], [3, 0, 2, 1, 1, 1])
        d3 = hb.traffic_delta(); d3.pop("_totals")                 # beat 2 failed: nothing was recorded, so the same difference comes again
        self.assertEqual(d3, d2)
        s.shutdown()

    def test_inflight_sent_is_the_peak_since_the_last_beat_and_a_failed_beat_keeps_it(self):
        hb.tsent.clear(); hb.peak_pending = 0
        base = {"fwd": 0, "r401": 0, "r400": 0, "c2u": 0, "u2c": 0, "inflight": 0}
        s = self.serve([{**base, "peak": 30}, {**base, "peak": 4}, {**base, "peak": 2}, {**base}])
        d1 = hb.traffic_delta(); d1.pop("_totals")
        self.assertEqual(d1["inflight"], 30)                                  # the sample was 0; the peak is what the page shows
        d2 = hb.traffic_delta(); t2 = d2.pop("_totals")
        self.assertEqual(d2["inflight"], 30)                                  # beat 1 failed (no reset): the 30 is not lost
        hb.peak_pending = 0                                                    # what a successful beat does
        d3 = hb.traffic_delta(); d3.pop("_totals")
        self.assertEqual(d3["inflight"], 2)
        hb.peak_pending = 0
        d4 = hb.traffic_delta(); d4.pop("_totals")
        self.assertEqual(d4["inflight"], 0)                                   # an older proxy with no peak: the sample (0)
        s.shutdown()

    def test_a_401_counted_after_one_beat_shows_in_the_next_beat_exactly_once(self):
        hb.tsent.clear(); hb.peak_pending = 0
        z = {"fwd": 0, "r400": 0, "c2u": 0, "u2c": 0, "inflight": 0}
        s = self.serve([{**z, "r401": 0}, {**z, "r401": 1, "fwd": 4}, {**z, "r401": 1, "fwd": 4}])
        d1 = hb.traffic_delta(); t1 = d1.pop("_totals"); hb.tsent.update(t1); hb.peak_pending = 0
        self.assertEqual(d1["r401"], 0)                                       # the beat before the 401: still 0 (a read here is not a bug)
        d2 = hb.traffic_delta(); t2 = d2.pop("_totals"); hb.tsent.update(t2); hb.peak_pending = 0
        self.assertEqual((d2["r401"], d2["fwd"]), (1, 4))                     # the next beat shows it
        d3 = hb.traffic_delta(); d3.pop("_totals")
        self.assertEqual(d3["r401"], 0)                                       # and only once
        s.shutdown()

    def test_a_failed_beat_carries_the_counts_to_the_next(self):
        hb.tsent.clear()
        s = self.serve([{"fwd": 5, "r401": 0, "r400": 0, "c2u": 1, "u2c": 2, "inflight": 1}, {"fwd": 8, "r401": 0, "r400": 0, "c2u": 4, "u2c": 6, "inflight": 1}])
        hb.traffic_delta()                                     # not recorded: the POST failed
        d = hb.traffic_delta(); d.pop("_totals")
        self.assertEqual((d["fwd"], d["c2u"], d["u2c"]), (8, 4, 6))
        s.shutdown()

    def test_no_proxy_means_no_traffic_field(self):
        hb.STATUS_URL = "http://127.0.0.1:1/_traffic"
        self.assertIsNone(hb.traffic_delta())


class BuildInfoTest(unittest.TestCase):
    def run_with(self, answers):
        class R:
            def __init__(s, out, code=0): s.stdout, s.returncode = out, code
        def run(cmd, **kw):
            key = " ".join(cmd[3:]); out = answers.get(key)
            return R(out + "\n") if out is not None else R("", 1)
        return run

    def test_release_is_the_code_ref_tag_and_commit_is_short(self):
        run = self.run_with({"rev-parse HEAD": "a94539b4d2c1e8f09a7b6c5d4e3f2a1b0c9d8e7f"})
        self.assertEqual(hb.build_info("/x", run, {"CODE_REF": "v2026.12.24-12"}), {"release": "v2026.12.24-12", "commit": "a94539b4d2c1"})

    def test_a_branch_ref_falls_back_to_the_exact_tag_at_head_else_none(self):
        run = self.run_with({"rev-parse HEAD": "a94539b4d2c1e8f09a7b6c5d4e3f2a1b0c9d8e7f", "tag --points-at HEAD": "v2026.12.24-14"})
        self.assertEqual(hb.build_info("/x", run, {"CODE_REF": "devops"})["release"], "v2026.12.24-14")
        run = self.run_with({"rev-parse HEAD": "a94539b4d2c1e8f09a7b6c5d4e3f2a1b0c9d8e7f"})
        self.assertEqual(hb.build_info("/x", run, {}), {"release": None, "commit": "a94539b4d2c1"})

    def test_stable_resolves_to_the_version_tag_at_the_same_commit(self):
        head = "f4ef4ad31454e8f09a7b6c5d4e3f2a1b0c9d8e7f"
        run = self.run_with({"rev-parse HEAD": head, "tag --points-at HEAD": "stable\nv2026.12.24-19\nv2026.12.24-20\nv2026.12.24-9"})
        self.assertEqual(hb.build_info("/x", run, {"CODE_REF": "stable"}), {"release": "v2026.12.24-20", "commit": "f4ef4ad31454"})   # newest by number, never "stable"
        run = self.run_with({"rev-parse HEAD": head, "tag --points-at HEAD": "stable"})
        self.assertIsNone(hb.build_info("/x", run, {"CODE_REF": "stable"})["release"])                    # only a moving tag here: no release name

    def test_no_git_means_nothing_reported_and_never_raises(self):
        def boom(*a, **k): raise OSError()
        self.assertEqual(hb.build_info("/x", boom, {"CODE_REF": "main"}), {"release": None, "commit": None})

if __name__ == "__main__":
    unittest.main()
