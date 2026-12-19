"""Defensive verification with temporary fixtures, no real host actions."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import perf_plus as pp


class ActionVerificationTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.trash = self.root / "Trash"
        self.undo = self.root / "Undo"
        self.now = time.time()
        self.clear = mock.patch.object(pp, "_destructive_blocked", return_value=None)
        self.clear.start()
        self.addCleanup(self.clear.stop)
        self.open_probe = mock.patch.object(pp, "_cache_directory_open", return_value=False)
        self.open_probe.start()
        self.addCleanup(self.open_probe.stop)

    def target(self, location="Library/Caches/Homebrew/old"):
        path = self.home / location
        path.mkdir(parents=True)
        child = path / "asset"
        child.write_bytes(b"sample" * 1024)
        old = self.now - 45 * 86400
        os.utime(child, (old, old))
        os.utime(path, (old, old))
        return path

    def apply(self, path, category="homebrew_cache", max_total_bytes=100000):
        return pp.apply_dev_cache_manifest(
            {"items": [{"path": str(path), "category": category,
                        "size_bytes": 1, "age_days": 99}]},
            confirm=True, trash_dir=str(self.trash), undo_dir=str(self.undo),
            home=str(self.home), now=self.now, max_total_bytes=max_total_bytes)

    def test_declared_category_is_not_authority(self):
        path = self.target("Documents/coursework")
        out = self.apply(path)
        self.assertFalse(out["applied"])
        self.assertTrue(path.exists())
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "cache_outside_allowlist")

    def test_cache_alias_to_non_cache_location_is_denied(self):
        path = self.target("Documents/coursework")
        symlink = self.home / "Library/Caches/Homebrew"
        symlink.parent.mkdir(parents=True)
        symlink.symlink_to(path.parent, target_is_directory=True)
        out = self.apply(symlink / path.name)
        self.assertFalse(out["applied"])
        self.assertTrue(path.exists())
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "cache_symlink_component")

    def test_new_child_in_aged_tree_blocks(self):
        path = self.target()
        os.utime(path / "asset", (self.now, self.now))
        out = self.apply(path)
        self.assertFalse(out["applied"])
        self.assertTrue(path.exists())
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "cache_tree_recent_entry")

    def test_open_probe_unknown_blocks(self):
        path = self.target()
        with mock.patch.object(pp, "_cache_directory_open", return_value=None):
            out = self.apply(path)
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "open_check_unavailable")
        self.assertTrue(path.exists())

    def test_actual_allocated_budget_not_manifest_claim(self):
        path = self.target()
        out = self.apply(path, max_total_bytes=1)
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "cache_apply_size_budget")
        self.assertTrue(path.exists())

    def test_staging_uses_journal_and_does_not_claim_disk_space_freed(self):
        path = self.target()
        out = self.apply(path)
        self.assertTrue(out["applied"], out)
        self.assertGreater(out["staged_bytes"], 1)
        self.assertEqual(out["freed_bytes"], 0)
        self.assertFalse(path.exists())
        undo = json.loads(Path(out["undo_manifest"]).read_text())
        self.assertEqual(undo["journal"][0]["state"], "verified")
        self.assertTrue(Path(undo["journal"][0]["to"]).is_dir())

    def test_emergency_stop_between_precheck_and_move(self):
        path = self.target()
        with mock.patch.object(pp, "_destructive_blocked",
                               side_effect=[None, "emergency_stop"]):
            result = self.apply(path)
        self.assertFalse(result["applied"], result)
        self.assertTrue(path.exists())
        data = json.loads(Path(result["undo_manifest"]).read_text())
        self.assertEqual(data["journal"][0]["state"], "not_moved")
        self.assertEqual(data["journal"][0]["reason"], "emergency_stop")

    def test_journal_write_failure_never_moves_user_data(self):
        path = self.target()
        with mock.patch.object(pp, "_write_cache_undo", side_effect=OSError("blocked")):
            result = self.apply(path)
        self.assertFalse(result["applied"])
        self.assertTrue(path.exists())
        self.assertTrue(result["errors"])

    def test_existing_original_cannot_pass_postcheck_or_be_overwritten(self):
        original = self.root / "origin"
        staged = self.root / "staged"
        original.write_bytes(b"new")
        staged.write_bytes(b"old")
        out = pp.crosscheck_postcheck(str(staged), str(original))
        self.assertFalse(out["ok"])
        self.assertFalse(out["restored"])
        self.assertEqual(original.read_bytes(), b"new")
        self.assertEqual(staged.read_bytes(), b"old")

    def test_failed_git_status_is_unknown_not_clean(self):
        runner = lambda cmd: subprocess.CompletedProcess(cmd, 128, "", "unknown")
        self.assertTrue(pp.git_is_dirty(str(self.home), runner=runner))
        runner = lambda cmd: subprocess.CompletedProcess(cmd, 0, "", "")
        self.assertFalse(pp.git_is_dirty(str(self.home), runner=runner))

    def test_signal_delivery_is_not_verified_exit(self):
        base = self.root / "baseline.json"
        pp.security_guard_cycle(now=self.now, home=str(self.home),
                                baseline_path=str(base), snapshot=[])
        path = self.home / "tool"
        path.write_bytes(b"fixture")
        item = {"kind": "process", "name": "fixture", "program": str(path),
                "path": str(path), "pid": 7171}
        conf = {"reason": "fixture", "tier": "verified", "reasons": "fixture",
                "suppressed": False, "action": "quarantine", "signals": [],
                "hard_signals": [], "medium_signals": []}
        kill = mock.Mock(return_value=True)
        with mock.patch.object(pp, "sec_confidence", return_value=conf), \
             mock.patch.object(pp, "_sec_quarantine_targets", return_value=[]):
            out = pp.security_guard_cycle(
                now=self.now, home=str(self.home), baseline_path=str(base),
                snapshot=[item], trash_dir=str(self.trash), undo_dir=str(self.undo),
                kill_fn=kill, alive_fn=lambda _pid: None,
                pid_probe_fn=lambda _pid: {"exe": str(path)})
        self.assertEqual(kill.call_count, 1)
        self.assertFalse(out["quarantined"][0]["terminated"])
        self.assertEqual(out["quarantined"][0]["kill_blocked"], "process_exit_unverified")
        self.assertEqual(out["verified_effects"], [])
        self.assertFalse(any(a.startswith("sec_quarantine:") for a in out["actions"]))
        self.assertTrue(out["pending_approvals"])
        self.assertTrue(path.exists())
