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
        self.assertEqual(got, {"hold": True, "more": False, "hid": "h", "tunnel": None, "successor": False})
        got = sweep.claim({}, ask=lambda p, b: {"hold": False, "more": True}, sleep=lambda s: None)
        self.assertEqual(got, {"hold": False, "more": True, "hid": None, "tunnel": None, "successor": False})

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


if __name__ == "__main__":
    unittest.main()
