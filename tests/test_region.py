import importlib.util
import unittest
from pathlib import Path

root = Path(__file__).parent.parent / "scripts"
import sys
sys.path.insert(0, str(root))
import region_run  # noqa: E402

spec = importlib.util.spec_from_file_location("sweep", root / "sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


class RegionTests(unittest.TestCase):
    def test_region_ok_is_exact_and_fail_closed(self):
        self.assertTrue(region_run.region_ok("westus2", lambda: "westus2"))
        for bad in ("eastus2", None, "aws:us-west-2", ""):
            self.assertFalse(region_run.region_ok("westus2", lambda b=bad: b))
        self.assertFalse(region_run.region_ok(None, lambda: "westus2"))
        self.assertFalse(region_run.region_ok("west us", lambda: "west us"))

    def test_mismatch_releases_and_never_starts_the_runner(self):
        started, released = [], []
        out = region_run.run_region({"claim": True, "region": "westus2", "jit": "J"}, "x", lambda: "eastus2", lambda: released.append(1), lambda t: None,
                                    serve_fn=lambda r, j: started.append(j) or "Succeeded", download_fn=lambda p: p, host_os_fn=lambda: "linux")
        self.assertEqual((out, started, released), ("RegionMismatch", [], [1]))

    def test_unreadable_imds_releases_too(self):
        started, released = [], []
        out = region_run.run_region({"claim": True, "region": "westus2", "jit": "J"}, "x", lambda: None, lambda: released.append(1), lambda t: None,
                                    serve_fn=lambda r, j: started.append(j) or "Succeeded", download_fn=lambda p: p, host_os_fn=lambda: "linux")
        self.assertEqual((out, started, released), ("RegionMismatch", [], [1]))

    def test_match_starts_the_runner(self):
        started, released = [], []
        out = region_run.run_region({"claim": True, "region": "westus2", "jit": "J"}, "x", lambda: "westus2", lambda: released.append(1), lambda t: None,
                                    serve_fn=lambda r, j: started.append(j) or "Succeeded", download_fn=lambda p: p, host_os_fn=lambda: "linux")
        self.assertEqual((out, started, released), ("Succeeded", ["J"], []))

    def test_claim_passes_the_config_through(self):
        got = sweep.claim({}, ask=lambda p, b: {"claim": True, "region": "westus2", "jit": "J", "hold": False, "more": False}, sleep=lambda s: None)
        self.assertEqual((got["claim"], got["region"], got["jit"]), (True, "westus2", "J"))


if __name__ == "__main__":
    unittest.main()
