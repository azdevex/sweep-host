import importlib.util
import unittest
import urllib.error
from pathlib import Path

spec = importlib.util.spec_from_file_location("sweep", Path(__file__).parent.parent / "scripts" / "sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


class Clock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


class SweepTests(unittest.TestCase):
    def test_claim_answers(self):
        got = sweep.claim({}, ask=lambda p, b: {"hold": True, "hid": "h"}, sleep=lambda s: None)
        self.assertEqual(got, {"hold": True, "more": False, "hid": "h", "tunnel": None, "successor": False, "until": None})
        got = sweep.claim({}, ask=lambda p, b: {"hold": False, "more": True}, sleep=lambda s: None)
        self.assertEqual(got, {"hold": False, "more": True, "hid": None, "tunnel": None, "successor": False, "until": None})

    def test_claim_refusal_is_not_retried_but_network_errors_are(self):
        calls = []

        def refuse(p, b):
            calls.append(1)
            raise urllib.error.HTTPError("u", 409, "x", {}, None)
        self.assertEqual(sweep.claim({}, ask=refuse, sleep=lambda s: None)["more"], False)
        self.assertEqual(len(calls), 1)
        flaky = iter([OSError(), {"hold": True, "hid": "h"}])

        def ask(p, b):
            v = next(flaky)
            if isinstance(v, Exception):
                raise v
            return v
        self.assertTrue(sweep.claim({}, ask=ask, sleep=lambda s: None)["hold"])

    def test_hold_until_end(self):
        c = Clock()
        answers = iter([{"action": "hold"}] * 3 + [{"action": "end"}])
        self.assertEqual(sweep.hold("h", ask=lambda p, b: next(answers), sleep=c.sleep, clock=c.now), "Ended")
        self.assertEqual(c.t, 4 * sweep.POLL_SECONDS)

    def test_successor_reports_ready_on_every_poll_and_the_first_is_immediate(self):
        c = Clock(); sent = []
        answers = iter([{"action": "hold"}, {"action": "hold"}, {"action": "end"}])
        def ask(path, body):
            sent.append((c.t, body)); return next(answers)
        self.assertEqual(sweep.hold("h", ask=ask, sleep=c.sleep, clock=c.now, ready=True), "Ended")
        self.assertEqual([b for _, b in sent], [{"hid": "h", "ready": True}] * 3)
        self.assertEqual(sent[0][0], 0)  # the first poll comes before any sleep
        self.assertEqual(sent[1][0] - sent[0][0], sweep.POLL_SECONDS)
        plain = []
        sweep.hold("h", ask=lambda p, b: (plain.append(b), {"action": "end"})[1], sleep=c.sleep, clock=c.now)
        self.assertEqual(plain, [{"hid": "h"}])

    def test_tunnel_ready_needs_the_local_proxy_401_and_a_connected_cloudflared(self):
        answers = {"http://127.0.0.1:8787/p/x": iter([None, 401, 401]), "http://127.0.0.1:20241/ready": iter([503, 200])}
        def status(url):
            v = next(answers[url]); 
            if v is None: raise OSError()
            return v
        self.assertTrue(sweep.tunnel_ready(sleep=lambda s: None, status=status))
        self.assertFalse(sweep.tunnel_ready(tries=3, sleep=lambda s: None, status=lambda u: 503))

    def test_hold_tolerates_blips_then_lets_go(self):
        c = Clock()

        def down(p, b):
            raise OSError()
        self.assertEqual(sweep.hold("h", ask=down, sleep=c.sleep, clock=c.now), "Lost")
        blip = iter([OSError(), {"action": "hold"}, {"action": "end"}])

        def ask(p, b):
            v = next(blip)
            if isinstance(v, Exception):
                raise v
            return v
        self.assertEqual(sweep.hold("h", ask=ask, sleep=Clock().sleep, clock=Clock().now), "Ended")

    def test_hold_deadline(self):
        c = Clock()
        self.assertEqual(sweep.hold("h", ask=lambda p, b: {"action": "hold"}, sleep=c.sleep, clock=c.now), "Deadline")

    def test_self_drain_when_a_peer_is_connected(self):
        c = Clock(); drained = []; sent = []
        def ask(p, b):
            sent.append(b); return {"action": "hold", "peers": 1}
        out = sweep.hold("h", ask=ask, sleep=c.sleep, clock=c.now, until=100_000, now=lambda: 0.0, drain=lambda end: drained.append(end) or "Drained")
        self.assertEqual((out, drained), ("Drained", ["hold done"]))
        self.assertTrue(all(b.get("v") == 2 for b in sent))
        self.assertGreaterEqual(c.t, 100)          # not before the mark
        self.assertLess(c.t, 100 + sweep.POLL_SECONDS + 1)

    def test_sole_connector_serves_on_then_drains_without_successor(self):
        c = Clock(); drained = []
        out = sweep.hold("h", ask=lambda p, b: {"action": "hold", "peers": 0}, sleep=c.sleep, clock=c.now, until=100_000, now=lambda: 0.0, drain=lambda end: drained.append(end) or "Drained")
        self.assertEqual((out, drained), ("Drained", ["drained without successor"]))
        self.assertGreaterEqual(c.t, 100 + sweep.DEFER_SECONDS)
        self.assertLess(c.t, 100 + sweep.DEFER_SECONDS + sweep.DEFER_CHECK_SECONDS + sweep.POLL_SECONDS)

    def test_sole_connector_drains_as_soon_as_a_successor_connects(self):
        c = Clock(); drained = []
        def ask(p, b):
            return {"action": "hold", "peers": 1 if c.t >= 100 + 600 else 0}
        out = sweep.hold("h", ask=ask, sleep=c.sleep, clock=c.now, until=100_000, now=lambda: 0.0, drain=lambda end: drained.append(end) or "Drained")
        self.assertEqual(drained, ["hold done"]); self.assertLess(c.t, 100 + 600 + sweep.DEFER_CHECK_SECONDS + sweep.POLL_SECONDS)

    def test_drain_order_cloudflared_exits_then_inflight_zero_then_hold_closed(self):
        class Proc:
            def __init__(self, name, log): self.name, self.log, self.alive = name, log, True
            def send_signal(self, s): self.log.append(self.name + " SIGTERM")
            def poll(self): return None if self.alive else 0
            def terminate(self): self.log.append(self.name + " terminate"); self.alive = False
            def wait(self, timeout=None): pass
            def kill(self): self.alive = False
        log = []; c = Clock(); proxy, cf = Proc("proxy", log), Proc("cf", log)
        real_sleep = c.sleep; counts = iter([2, 2, 1, 0])
        def sleep(s):
            real_sleep(s)
            if c.t >= 6: cf.alive = False
        sent = []
        def ask(p, b): sent.append(b); return {}
        out = sweep.drain_node("h", [proxy, cf], "hold done", ask=ask, sleep=sleep, clock=c.now, count=lambda: next(counts))
        self.assertEqual(out, "Drained"); self.assertEqual(log, ["cf SIGTERM", "proxy terminate"])
        self.assertEqual(sent[0], {"hid": "h", "v": 2, "drain": True, "inflight": 2}); self.assertEqual(sent[-1], {"hid": "h", "v": 2, "done": True, "end": "hold done", "inflight": 0})
        self.assertGreaterEqual(c.t, 6)

    def test_drain_flushes_traffic_at_drain_and_before_the_proxy_stops(self):
        class Proc:
            def __init__(self, name, log): self.name, self.log, self.alive = name, log, True
            def send_signal(self, s): self.log.append(self.name + " SIGTERM")
            def poll(self): return None if self.alive else 0
            def terminate(self): self.log.append(self.name + " terminate"); self.alive = False
            def wait(self, timeout=None): pass
            def kill(self): self.alive = False
        log = []; c = Clock(); proxy, cf = Proc("proxy", log), Proc("cf", log); counts = iter([1, 1, 0])
        def sleep(s):
            c.sleep(s); cf.alive = False
        sweep.drain_node("h", [proxy, cf], "hold done", ask=lambda p, b: {}, sleep=sleep, clock=c.now, count=lambda: next(counts), flush=lambda: log.append("flush"))
        self.assertEqual(log, ["flush", "cf SIGTERM", "flush", "proxy terminate"])

    def test_flush_heartbeat_signals_it_and_tolerates_none_and_failures(self):
        class P:
            sent = []
            def send_signal(self, s): self.sent.append(s)
        p = P(); slept = []
        sweep.flush_heartbeat(p, sleep=slept.append); sweep.flush_heartbeat(None)
        self.assertEqual(p.sent, [sweep.signal.SIGUSR1]); self.assertEqual(slept, [4])
        class Bad:
            def send_signal(self, s): raise OSError()
        sweep.flush_heartbeat(Bad(), sleep=slept.append)

    def test_schedule_off_drains_a_sole_connector_at_the_mark(self):
        c = Clock(); drained = []
        out = sweep.hold("h", ask=lambda p, b: {"action": "hold", "peers": 0, "schedule": False}, sleep=c.sleep, clock=c.now, until=100_000, now=lambda: 0.0, drain=lambda end: drained.append(end) or "Drained")
        self.assertEqual(out, "Drained"); self.assertEqual(drained, ["drained without successor"]); self.assertLess(c.t, 100 + 60)

    def test_deferral_ends_before_the_job_loop_limit(self):
        c = Clock(); drained = []
        until = (sweep.MAX_SECONDS - 60) * 1000          # the mark is a minute before the loop's own deadline
        out = sweep.hold("h", ask=lambda p, b: {"action": "hold", "peers": 0, "schedule": True}, sleep=c.sleep, clock=c.now, until=until, now=lambda: 0.0, drain=lambda end: drained.append(end) or "Drained")
        self.assertEqual(out, "Drained"); self.assertEqual(drained, ["drained without successor"]); self.assertLess(c.t, sweep.MAX_SECONDS)

    def test_drain_is_bounded_when_cloudflared_and_the_proxy_never_settle(self):
        class Proc:
            def __init__(self, name, log): self.name, self.log = name, log
            def send_signal(self, s): self.log.append(self.name + " SIGTERM")
            def poll(self): return None
            def terminate(self): self.log.append(self.name + " terminate")
            def wait(self, timeout=None): pass
            def kill(self): self.log.append(self.name + " kill")
        log = []; c = Clock(); sent = []
        def ask(p, b): sent.append(b); return {}
        out = sweep.drain_node("h", [Proc("proxy", log), Proc("cf", log)], "hold done", ask=ask, sleep=c.sleep, clock=c.now, count=lambda: 3)
        self.assertEqual(out, "Drained"); self.assertLessEqual(c.t, sweep.DRAIN_BOUND + 5)
        self.assertEqual(sent[-1], {"hid": "h", "v": 2, "done": True, "end": "hold done", "inflight": 3})
        self.assertIn("proxy terminate", log)


class FetchProxyPin(unittest.TestCase):
    def test_script_takes_an_optional_release_tag_that_beats_stable(self):
        text = (Path(__file__).parent.parent / "scripts" / "fetch-proxy.sh").read_text()
        self.assertIn('given="$3"', text)
        self.assertIn('tag=$given', text)
        self.assertLess(text.index('tag=$given'), text.index('refs/tags/stable'.join(["'", "'"]) if False else 'tag=$(printf'))

    def test_only_a_release_tag_pins_the_proxy(self):
        text = (Path(__file__).parent.parent / "scripts" / "sweep.py").read_text()
        self.assertIn('release_pin()', text); self.assertIn('v[0-9]', text)

    def test_release_pin_reads_the_tag_at_head_and_ignores_stable_and_branches(self):
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as d:
            run = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d, check=True, capture_output=True)
            run("init", "-q"); run("commit", "-q", "--allow-empty", "-m", "x"); run("tag", "stable"); run("tag", "v2026.12.24-3"); run("tag", "other")
            orig = sweep.__file__; sweep.__file__ = str(Path(d) / "sweep.py")
            try:
                self.assertEqual(sweep.release_pin(), "v2026.12.24-3")
                run("tag", "-d", "v2026.12.24-3")
                self.assertEqual(sweep.release_pin(), "")
            finally:
                sweep.__file__ = orig


if __name__ == "__main__":
    unittest.main()
