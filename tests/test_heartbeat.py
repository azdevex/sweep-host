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


if __name__ == "__main__":
    unittest.main()
