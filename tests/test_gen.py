import importlib.util
import unittest
from pathlib import Path

root = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("gen", root / "scripts" / "gen_thread.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


class GenTests(unittest.TestCase):
    def test_thread_yml_is_current(self):
        self.assertEqual((root / ".github" / "workflows" / "thread.yml").read_text(encoding="utf-8"), gen.render())

    def test_chain_shape(self):
        text = gen.render()
        self.assertEqual(text.count("\n  link"), gen.MAX_CHAIN)
        self.assertIn("needs: link28\n    if: ${{ contains(needs.*.outputs.hasmorejobs, 'true') && inputs.chain_length > 29 }}", text)
        self.assertNotIn("link30", text)


if __name__ == "__main__":
    unittest.main()


class CheckoutFetchesTags(unittest.TestCase):
    def test_every_link_checks_out_with_tags_so_a_stable_checkout_can_name_its_release(self):
        text = (root / ".github" / "workflows" / "thread.yml").read_text()
        self.assertEqual(text.count("actions/checkout@v4"), text.count("fetch-tags: true"))
        self.assertGreater(text.count("fetch-tags: true"), 0)
