"""Windows region links: CPU registry parsing, the OS check before the runner starts, the payload's os, the generated chain."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

root = Path(__file__).parent.parent
sys.path.insert(0, str(root / "scripts"))
import cpu_profile  # noqa: E402
import region_run  # noqa: E402

spec = importlib.util.spec_from_file_location("sweep", root / "scripts" / "sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)

INTEL = {"VendorIdentifier": "GenuineIntel", "ProcessorNameString": "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz", "Identifier": "Intel64 Family 6 Model 106 Stepping 6"}
AMD = {"VendorIdentifier": "AuthenticAMD", "ProcessorNameString": "AMD EPYC 7763 64-Core Processor  ", "Identifier": "AMD64 Family 25 Model 1 Stepping 1"}


class WindowsCpu(unittest.TestCase):
    def test_registry_values_become_the_linux_fields_and_no_flags(self):
        p = cpu_profile.parse_windows_cpu(INTEL)
        self.assertEqual(p, {"vendor_id": "GenuineIntel", "model_name": "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz", "cpu_family": "6", "model": "106", "stepping": "6"})
        self.assertNotIn("flags", p)
        self.assertNotIn("flags_hash", p)
        a = cpu_profile.parse_windows_cpu(AMD)
        self.assertEqual((a["vendor_id"], a["model_name"], a["cpu_family"], a["model"], a["stepping"]), ("AuthenticAMD", "AMD EPYC 7763 64-Core Processor", "25", "1", "1"))

    def test_missing_or_odd_values_give_fewer_fields_never_an_error(self):
        self.assertEqual(cpu_profile.parse_windows_cpu({}), {})
        self.assertEqual(cpu_profile.parse_windows_cpu(None), {})
        self.assertEqual(cpu_profile.parse_windows_cpu({"Identifier": "ARMv8 (64-bit) Family 8 Model 0xD0C"}), {})
        self.assertEqual(cpu_profile.parse_windows_cpu({"VendorIdentifier": "x" * 200})["vendor_id"], "x" * 32)

    def test_profile_with_a_windows_cpuinfo_block_adds_vm_size_only(self):
        got = cpu_profile.profile({"compute": {"vmSize": "Standard_D4ads_v5"}}, cpuinfo=cpu_profile.parse_windows_cpu(INTEL))
        self.assertEqual(got["vm_size"], "Standard_D4ads_v5")
        self.assertNotIn("flags", got)

    def test_reading_the_registry_off_windows_is_empty_not_an_error(self):
        if sys.platform != "win32":
            self.assertEqual(cpu_profile.read_windows_cpu(), {})


class OsCheck(unittest.TestCase):
    def run_region(self, answer, host):
        started, released = [], []
        out = region_run.run_region(answer, "x", lambda: "westus2", lambda: released.append(1), lambda t: None,
                                    serve_fn=lambda r, j: started.append(j) or "Succeeded", download_fn=lambda p: p, host_os_fn=lambda: host)
        return out, started, released

    def test_the_machine_must_be_the_os_the_relay_named(self):
        win = {"claim": True, "region": "westus2", "jit": "J", "os": "windows"}
        self.assertEqual(self.run_region(win, "windows"), ("Succeeded", ["J"], []))
        self.assertEqual(self.run_region(win, "linux"), ("WrongOs", [], [1]))
        self.assertEqual(self.run_region({**win, "os": "linux"}, "windows"), ("WrongOs", [], [1]))

    def test_an_answer_without_os_is_linux_as_before(self):
        old = {"claim": True, "region": "westus2", "jit": "J"}
        self.assertEqual(self.run_region(old, "linux"), ("Succeeded", ["J"], []))
        self.assertEqual(self.run_region(old, "windows"), ("WrongOs", [], [1]))

    def test_region_is_still_checked_first(self):
        out = region_run.run_region({"claim": True, "region": "westus2", "jit": "J", "os": "windows"}, "x", lambda: "eastus2", lambda: None, lambda t: None, host_os_fn=lambda: "windows")
        self.assertEqual(out, "RegionMismatch")

    def test_each_os_has_a_pinned_official_package(self):
        self.assertTrue(region_run.ASSETS["windows"][0].endswith(".zip") and re.fullmatch(r"[0-9a-f]{64}", region_run.ASSETS["windows"][1]))
        self.assertTrue(region_run.ASSETS["linux"][0].endswith(".tar.gz"))

    def test_the_link_reports_the_os_it_runs_on(self):
        self.assertIn(sweep.this_os(), ("linux", "windows", "macos"))
        self.assertEqual(sweep.this_os(), {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux"))


class ClaimToRun(unittest.TestCase):
    """The whole path: the Worker's answer goes through claim() (which rebuilds it) into run_region. The first Windows proof lost the os here."""
    def through(self, answer, host):
        got = sweep.claim({}, ask=lambda path, body: answer, sleep=lambda s: None)
        started, released = [], []
        out = region_run.run_region(got, "x", lambda: "westus2", lambda: released.append(1), lambda t: None,
                                    serve_fn=lambda r, j: started.append(j) or "Succeeded", download_fn=lambda p: p, host_os_fn=lambda: host)
        return got, out, started, released

    def test_windows_answer_keeps_its_os_and_starts_the_runner(self):
        got, out, started, released = self.through({"claim": True, "region": "westus2", "jit": "J", "os": "windows"}, "windows")
        self.assertEqual(got["os"], "windows")
        self.assertEqual((out, started, released), ("Succeeded", ["J"], []))

    def test_linux_answer_keeps_its_os_and_starts_the_runner(self):
        got, out, started, released = self.through({"claim": True, "region": "westus2", "jit": "J", "os": "linux"}, "linux")
        self.assertEqual(got["os"], "linux")
        self.assertEqual((out, started, released), ("Succeeded", ["J"], []))

    def test_an_old_worker_answer_without_os_is_linux(self):
        got, out, started, released = self.through({"claim": True, "region": "westus2", "jit": "J"}, "linux")
        self.assertEqual((out, started), ("Succeeded", ["J"]))
        self.assertEqual(self.through({"claim": True, "region": "westus2", "jit": "J"}, "windows")[1], "WrongOs")

    def test_a_windows_answer_on_a_linux_machine_is_refused_through_claim_too(self):
        got, out, started, released = self.through({"claim": True, "region": "westus2", "jit": "J", "os": "windows"}, "linux")
        self.assertEqual((out, started, released), ("WrongOs", [], [1]))


class RunnerStart(unittest.TestCase):
    def test_windows_starts_run_cmd_through_cmd_exe_like_the_live_relay(self):
        calls = []
        class Fake:
            class stdout:
                def __iter__(self): return iter([])
                def close(self): pass
            stdout = stdout()
            def wait(self, timeout=None): return 0
        orig = (region_run.subprocess.Popen, region_run.host_os)
        try:
            region_run.subprocess.Popen = lambda cmd, **kw: calls.append(cmd) or Fake()
            region_run.host_os = lambda: "windows"
            region_run.serve(Path("."), "JIT")
            region_run.host_os = lambda: "linux"
            region_run.serve(Path("."), "JIT")
        finally:
            region_run.subprocess.Popen, region_run.host_os = orig
        self.assertEqual(calls[0], ["cmd.exe", "/d", "/c", "run.cmd", "--jitconfig", "JIT"])
        self.assertEqual(calls[1], ["./run.sh", "--jitconfig", "JIT"])

    def test_the_runner_works_under_runner_temp_when_there_is_one_and_a_locked_file_never_fails_the_link(self):
        with tempfile.TemporaryDirectory() as t:
            old = os.environ.get("RUNNER_TEMP")
            try:
                os.environ["RUNNER_TEMP"] = t
                self.assertEqual(region_run.work_root(), t)
                seen = []
                out = region_run.run_region({"claim": True, "region": "westus2", "jit": "J", "os": "linux"}, "x", lambda: "westus2", lambda: None, lambda m: None,
                                            serve_fn=lambda r, j: seen.append(str(r)) or "Succeeded", download_fn=lambda p: seen.append(str(p)) or p, host_os_fn=lambda: "linux")
                self.assertEqual(out, "Succeeded"); self.assertTrue(seen[0].startswith(t))
                os.environ["RUNNER_TEMP"] = os.path.join(t, "missing")
                self.assertIsNone(region_run.work_root())
                del os.environ["RUNNER_TEMP"]
                self.assertIsNone(region_run.work_root())
            finally:
                if old is None: os.environ.pop("RUNNER_TEMP", None)
                else: os.environ["RUNNER_TEMP"] = old
        self.assertIn("ignore_cleanup_errors=True", (root / "scripts" / "region_run.py").read_text(encoding="utf-8"))


class SlotSweepBody(unittest.TestCase):
    def sent(self, cpu):
        sent = []
        orig = (sweep.claim, sweep.imds_region, sweep.cpu_block)
        env = dict(os.environ)
        try:
            sweep.imds_region = lambda: "eastus2"; sweep.cpu_block = lambda: cpu
            sweep.claim = lambda body, *a, **k: sent.append(body) or {"hold": False, "more": False, "hid": None}
            os.environ.update(SWEEP_RUN="a" * 24, SWEEP_THREAD="0", SWEEP_LINK="1")
            sweep.main()
        finally:
            sweep.claim, sweep.imds_region, sweep.cpu_block = orig
        return sent[0]

    def test_a_linux_slot_sweep_claim_body_only_gains_os_and_cpu(self):
        today = {"id": "a" * 24, "thread": 0, "link": 1, "region": "eastus2", "v": 2}   # what region-test-1 sends
        body = self.sent({"vendor_id": "AuthenticAMD"})
        self.assertEqual({k: v for k, v in body.items() if k not in ("os", "cpu")}, today)
        self.assertEqual(set(body) - set(today), {"os", "cpu"})
        self.assertEqual(body["os"], sweep.this_os())
        self.assertEqual(set(self.sent({})) - set(today), {"os"}, "no cpu key when nothing could be read")


class Workflows(unittest.TestCase):
    def plan(self, payload):
        text = (root / ".github" / "workflows" / "host.yml").read_text(encoding="utf-8")
        code = re.search(r"python3 - <<'PY'\n(.*?)\n\s*PY\n", text, re.S).group(1)
        code = "\n".join(line[10:] if line.startswith(" " * 10) else line for line in code.splitlines())
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            r = subprocess.run([sys.executable, "-c", code], env={**os.environ, "PAYLOAD": json.dumps(payload), "GITHUB_OUTPUT": str(out)}, capture_output=True, text=True)
            return r.returncode, dict(l.split("=", 1) for l in out.read_text().splitlines()) if out.exists() else {}

    def test_payload_os_defaults_to_linux_and_is_validated(self):
        base = {"mode": "region", "id": "a" * 24, "threads": "2", "chain_length": "6"}
        self.assertEqual(self.plan(base)[1]["os"], "linux")
        self.assertEqual(self.plan({**base, "os": "windows"})[1]["os"], "windows")
        self.assertEqual(self.plan({**base, "os": "linux"})[1]["os"], "linux")
        for bad in ("macos", "Windows", "", "windows;x"):
            self.assertNotEqual(self.plan({**base, "os": bad})[0], 0)
        self.assertNotEqual(self.plan({**base, "mode": "sweep", "os": "windows"})[0], 0, "a slot sweep stays Linux")
        self.assertEqual(self.plan({**base, "mode": "sweep"})[1]["os"], "linux")

    def test_host_passes_the_os_to_the_chain_and_the_chain_picks_the_runner_image(self):
        host = (root / ".github" / "workflows" / "host.yml").read_text(encoding="utf-8")
        self.assertIn("os: ${{ needs.plan.outputs.os }}", host)
        thread = (root / ".github" / "workflows" / "thread.yml").read_text(encoding="utf-8")
        self.assertEqual(thread.count("runs-on: ${{ inputs.os == 'windows' && 'windows-latest' || 'ubuntu-latest' }}"), 30)
        self.assertIn("default: linux", thread)
        self.assertEqual(thread.count("python scripts/sweep.py"), 30)

    def test_plan_job_and_every_non_link_job_stay_on_linux(self):
        host = (root / ".github" / "workflows" / "host.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-latest", host)


if __name__ == "__main__":
    unittest.main()
