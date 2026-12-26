"""Windows region links: CPU registry parsing, the OS check before the runner starts, the payload's os, the generated chain."""
import importlib.util
import json
import os
import re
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
