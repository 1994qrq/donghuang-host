import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("resource_profile", ROOT / "deploy/linux/resource-profile.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ResourceProfileTests(unittest.TestCase):
    def test_tiers_keep_low_hosts_conservative(self):
        self.assertEqual(module.profile(1 << 30), (256 << 20, 224 << 20, 192 << 20))
        self.assertEqual(module.profile(3 << 30), (512 << 20, 448 << 20, 384 << 20))
        self.assertEqual(module.profile(6 << 30), (1 << 30, 896 << 20, 768 << 20))

    def test_large_hosts_have_absolute_cap_and_headroom(self):
        maximum, high, go_limit = module.profile(64 << 30)
        self.assertEqual(maximum, 4 << 30)
        self.assertEqual(high, 3584 << 20)
        self.assertEqual(go_limit, 3 << 30)

    def test_render_is_systemd_dropin_and_gomemlimit(self):
        text = module.render(1 << 30, 896 << 20, 768 << 20)
        self.assertIn("[Service]", text)
        self.assertIn("MemoryHigh=896M", text)
        self.assertIn("MemoryMax=1024M", text)
        self.assertIn("Environment=GOMEMLIMIT=768MiB", text)
        self.assertTrue(text.startswith(module.MARKER))

    def test_unmanaged_dropin_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "10-donghuang-resources.conf"
            target.write_text("[Service]\nMemoryMax=300M\n")
            self.assertFalse(target.read_text().startswith(module.MARKER))


if __name__ == "__main__":
    unittest.main()
