"""Dedicated tests for modules previously without coverage + similarity wiring."""
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from sys_optimizer import (apps_compat, copilot, hardware_env, incidents,
                           perf_plus, plugins, similarity, timeline, twin)


class ModuleCoverageTests(unittest.TestCase):
    def test_apps_compat_decode_arch(self):
        self.assertEqual(apps_compat._decode_arch(0x0100000C, 0), "arm64")
        self.assertIsInstance(apps_compat._decode_arch(0, 0), str)

    def test_copilot_classify_intent(self):
        self.assertIsInstance(copilot._classify_intent("why is my mac slow"), str)
        self.assertIsInstance(copilot._classify_intent(""), str)

    def test_hardware_env_flatten_usb(self):
        out = hardware_env._flatten_usb_items(
            [{"_name": "Hub", "_items": [{"_name": "Mouse"}]}])
        self.assertIsInstance(out, list)
        self.assertEqual(hardware_env._flatten_usb_items([]), [])

    def test_incidents_parse_missing(self):
        out = incidents._parse_ips_report("/nonexistent/x.ips", 0, "user")
        self.assertIsInstance(out, dict)

    def test_plugins_validate_readonly_cmd(self):
        self.assertIsNotNone(plugins._validate_readonly_cmd(["rm", "-rf", "/"]))
        self.assertIsNone(plugins._validate_readonly_cmd(["uname", "-a"]))

    def test_timeline_safe_json(self):
        self.assertEqual(timeline._safe_json_dict('{"a": 1}'), {"a": 1})
        self.assertEqual(timeline._safe_json_dict("not json"), {})
        self.assertEqual(timeline._safe_json_dict(None), {})

    def test_twin_percentile_and_envelope(self):
        self.assertEqual(twin._percentile([1.0, 2.0, 3.0], 50), 2.0)
        env = twin._compute_envelope({"cpu": [1.0, 2.0, 3.0]})
        self.assertIn("cpu", env)

    def test_similarity_report_only_never_deletes(self):
        with tempfile.TemporaryDirectory() as td:
            a = os.path.join(td, "a.txt"); b = os.path.join(td, "b.txt")
            text = " ".join("word%d" % i for i in range(200))
            pathlib.Path(a).write_text(text)
            pathlib.Path(b).write_text(text)
            out = similarity.find_similar_groups([a, b])
            self.assertTrue(os.path.exists(a) and os.path.exists(b))
            self.assertIsInstance(out, dict)

    def test_similarity_wired_into_dup_cycle(self):
        with tempfile.TemporaryDirectory() as td:
            home = pathlib.Path(td)
            (home / "Downloads").mkdir()
            text = " ".join("word%d" % i for i in range(200))
            (home / "Downloads" / "a.txt").write_text(text)
            (home / "Downloads" / "b.txt").write_text(text)
            state = str(home / "state.json")
            result = perf_plus.dup_clean_cycle(
                now=2_000_000_000, home=str(home), state_path=state,
                dry_run=True, undo_dir=str(home / "undo"))
            self.assertTrue(result["ran"])
            self.assertIn("similar_groups", result)
            self.assertTrue(result["similar_report_only"])


if __name__ == "__main__":
    unittest.main()
