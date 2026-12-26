import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cpu_profile  # noqa: E402
import sweep  # noqa: E402

INFO = """processor\t: 0
vendor_id\t: AuthenticAMD
cpu family\t: 25
model\t\t: 17
model name\t: AMD EPYC 9V74 80-Core Processor
stepping\t: 1
flags\t\t: sse2 fpu avx avx2 avx512f
bugs\t\t: sysret_ss_attrs

processor\t: 1
vendor_id\t: SomethingElse
model name\t: second core must be ignored
flags\t\t: nothing
"""


class CpuProfileTests(unittest.TestCase):
    def test_parse_first_processor_fields_and_sorted_flags_with_hash(self):
        p = cpu_profile.parse_cpuinfo(INFO)
        self.assertEqual([p["vendor_id"], p["cpu_family"], p["model"], p["stepping"], p["model_name"]], ["AuthenticAMD", "25", "17", "1", "AMD EPYC 9V74 80-Core Processor"])
        self.assertEqual(p["flags"], "avx avx2 avx512f fpu sse2")
        self.assertRegex(p["flags_hash"], r"^[0-9a-f]{12}$")
        reordered = cpu_profile.parse_cpuinfo(INFO.replace("sse2 fpu avx avx2 avx512f", "avx512f avx2 avx fpu sse2"))
        self.assertEqual(reordered["flags_hash"], p["flags_hash"])   # same set, same hash

    def test_arm_features_empty_and_junk_never_raise(self):
        self.assertEqual(cpu_profile.parse_cpuinfo("Features\t: fp asimd\nCPU part\t: 0xd0c\n")["flags"], "asimd fp")
        self.assertEqual(cpu_profile.parse_cpuinfo(""), {})
        self.assertEqual(cpu_profile.parse_cpuinfo("no colon here\n\n\n"), {})
        self.assertEqual(cpu_profile.read_cpuinfo("/nonexistent/cpuinfo"), {})

    def test_vm_size_from_the_imds_answer_only_when_clean(self):
        self.assertEqual(cpu_profile.vm_size({"compute": {"vmSize": "Standard_D4ads_v6"}}), "Standard_D4ads_v6")
        self.assertIsNone(cpu_profile.vm_size({"compute": {"vmSize": "bad;size"}}))
        self.assertIsNone(cpu_profile.vm_size(None)); self.assertIsNone(cpu_profile.vm_size({}))

    def test_profile_merges_vm_size_and_is_empty_when_nothing_is_known(self):
        p = cpu_profile.profile({"compute": {"vmSize": "Standard_D4ads_v5"}}, cpu_profile.parse_cpuinfo(INFO))
        self.assertEqual(p["vm_size"], "Standard_D4ads_v5"); self.assertEqual(p["vendor_id"], "AuthenticAMD")
        self.assertEqual(cpu_profile.profile(None, {}), {})
        self.assertEqual(json.loads(json.dumps(p)), p)   # JSON-able as the claim body needs


class ClaimBodyTests(unittest.TestCase):
    def test_cpu_block_never_raises_and_main_sends_it_in_the_claim_body(self):
        sent = []
        sweep._IMDS_LAST["answer"] = {"compute": {"vmSize": "Standard_D4ads_v6"}}
        original = (sweep.claim, sweep.imds_region, sweep.cpu_block)
        try:
            sweep.imds_region = lambda: "eastus2"
            sweep.cpu_block = lambda: {"vendor_id": "AuthenticAMD", "vm_size": "Standard_D4ads_v6"}
            sweep.claim = lambda body, *a, **k: sent.append(body) or {"hold": False, "more": False, "hid": None}
            import os
            os.environ.update(SWEEP_RUN="a" * 24, SWEEP_THREAD="0", SWEEP_LINK="1")
            sweep.main()
            self.assertEqual(sent[0]["region"], "eastus2"); self.assertEqual(sent[0]["cpu"]["vendor_id"], "AuthenticAMD"); self.assertEqual(sent[0]["v"], 2)
            sweep.cpu_block = lambda: {}   # nothing readable: the old body, no cpu key
            sweep.main(); self.assertNotIn("cpu", sent[1])
        finally:
            sweep.claim, sweep.imds_region, sweep.cpu_block = original

    def test_cpu_block_swallows_a_broken_reader(self):
        real = cpu_profile.profile
        try:
            cpu_profile.profile = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
            self.assertEqual(sweep.cpu_block(), {})
        finally:
            cpu_profile.profile = real


if __name__ == "__main__":
    unittest.main()
