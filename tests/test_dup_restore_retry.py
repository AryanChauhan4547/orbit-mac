"""Duplicate undo regressions; all files and journal entries are synthetic."""
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import perf_plus as pp


class DuplicateRestoreRetryTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.trash = self.root / "trash"
        self.original = self.root / "original"
        self.trash.mkdir()
        self.original.mkdir()
        self.manifest = self.root / "undo.json"

    def entry(self, name):
        staged = self.trash / name
        staged.write_text(f"staged: {name}", encoding="utf-8")
        return {"from": str(self.original / name), "to": str(staged)}

    def set_entries(self, *entries):
        self.manifest.write_text(json.dumps({"moved": list(entries)}), encoding="utf-8")

    def read_manifest(self):
        return json.loads(self.manifest.read_text(encoding="utf-8"))

    def test_partial_move_leaves_only_failed_entry_pending_then_retries(self):
        completed = self.entry("already-done.txt")
        failed = self.entry("try-again.txt")
        self.set_entries(completed, failed)
        real_move = pp._rename_dup_restore_exclusive

        def flaky(src, dst):
            if src == failed["to"]:
                raise OSError(errno.EIO, "synthetic one-time failure")
            return real_move(src, dst)

        with mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=flaky):
            result = pp.restore_dup_manifest(str(self.manifest))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "partial_restore")
        self.assertEqual(result["actions"], ["dup_restore:1files"])
        self.assertTrue(Path(completed["from"]).is_file())
        self.assertTrue(Path(failed["to"]).is_file())
        on_disk = self.read_manifest()
        self.assertEqual(on_disk["restore_pending"], [1])
        self.assertNotIn("restored_epoch", on_disk)

        with mock.patch.object(pp, "_rename_dup_restore_exclusive", wraps=real_move) as move:
            retried = pp.restore_dup_manifest(str(self.manifest))
        move.assert_called_once_with(failed["to"], failed["from"])
        self.assertTrue(retried["ok"])
        self.assertEqual(Path(failed["from"]).read_text(encoding="utf-8"),
                         "staged: try-again.txt")
        self.assertEqual(len(self.read_manifest()["restore_result"]["restored"]), 2)
        self.assertIn("restored_epoch", self.read_manifest())
        self.assertEqual(pp.restore_dup_manifest(str(self.manifest))["reason"],
                         "already_restored")

    def test_failed_journal_preflight_does_not_touch_staged_file(self):
        one = self.entry("one.txt")
        self.set_entries(one)
        with mock.patch.object(pp, "_write_cache_undo", side_effect=PermissionError), \
                mock.patch.object(pp, "_rename_dup_restore_exclusive") as move:
            result = pp.restore_dup_manifest(str(self.manifest))
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "manifest_update_failed")
        self.assertEqual(result["phase"], "before_restore")
        move.assert_not_called()
        self.assertTrue(Path(one["to"]).is_file())
        self.assertFalse(Path(one["from"]).exists())
        self.assertNotIn("restored_epoch", self.read_manifest())

    def test_failed_journal_commit_reports_observed_move_but_not_completion(self):
        one = self.entry("one.txt")
        self.set_entries(one)
        real_write = pp._write_cache_undo
        calls = 0

        def fail_second(path, value):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise PermissionError("synthetic journal commit failure")
            return real_write(path, value)

        with mock.patch.object(pp, "_write_cache_undo", side_effect=fail_second):
            result = pp.restore_dup_manifest(str(self.manifest))
        self.assertFalse(result["ok"])
        self.assertEqual(result["phase"], "after_restore")
        self.assertEqual(result["restored"], [one])
        self.assertEqual(self.read_manifest()["restore_pending"], [0])
        self.assertNotIn("restored_epoch", self.read_manifest())
        self.assertEqual(Path(one["from"]).read_text(encoding="utf-8"), "staged: one.txt")
        self.assertFalse(Path(one["to"]).exists())

        # A later retry must reconcile the observed rename, not relabel it as
        # original_exists or report another filesystem action.
        with mock.patch.object(pp, "_rename_dup_restore_exclusive") as move:
            retried = pp.restore_dup_manifest(str(self.manifest))
        move.assert_not_called()
        self.assertTrue(retried["ok"], retried)
        self.assertEqual(retried["actions"], [])
        self.assertEqual(retried["reconciled"], [one])
        evidence = self.read_manifest()["restore_result"]
        self.assertEqual(evidence["restored"], [one])
        self.assertEqual(evidence["skipped"], [])

    def test_unrelated_destination_after_commit_failure_remains_unresolved(self):
        one = self.entry("replaced.txt")
        self.set_entries(one)
        write = pp._write_cache_undo

        def fail_commit(path, value):
            if value.get("restored_epoch"):
                raise OSError("synthetic commit failure")
            return write(path, value)

        with mock.patch.object(pp, "_write_cache_undo", side_effect=fail_commit):
            self.assertFalse(pp.restore_dup_manifest(str(self.manifest))["ok"])
        replacement = self.root / "replacement.txt"
        replacement.write_text("unrelated new file", encoding="utf-8")
        replacement.replace(one["from"])
        result = pp.restore_dup_manifest(str(self.manifest))
        self.assertFalse(result["ok"])
        self.assertEqual(result["skipped"][0]["reason"], "previous_move_unverified")
        self.assertEqual(result["actions"], [])
        self.assertEqual(self.read_manifest()["restore_pending"], [0])
        self.assertNotIn("restored_epoch", self.read_manifest())
        self.assertEqual(Path(one["from"]).read_text(), "unrelated new file")

    def test_pending_entry_cannot_adopt_replacement_staged_file(self):
        one = self.entry("try-again.txt")
        self.set_entries(one)
        with mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=OSError("busy")):
            self.assertFalse(pp.restore_dup_manifest(str(self.manifest))["ok"])
        replacement = self.root / "replacement.txt"
        replacement.write_text("not the staged file", encoding="utf-8")
        replacement.replace(one["to"])
        result = pp.restore_dup_manifest(str(self.manifest))
        self.assertFalse(result["ok"])
        self.assertEqual(result["skipped"][0]["reason"], "staged_identity_changed")
        self.assertEqual(self.read_manifest()["restore_pending"], [0])
        self.assertFalse(Path(one["from"]).exists())

    def test_postcheck_does_not_overwrite_destination_that_appears_during_rollback(self):
        one = self.entry("arrives-late.txt")
        old_move = pp.shutil.move
        exclusive = pp._rename_dup_restore_exclusive

        def racing(move):
            def apply(src, dst):
                Path(dst).write_text("the original has been recreated", encoding="utf-8")
                return move(src, dst)
            return apply

        with mock.patch.object(pp.shutil, "move", side_effect=racing(old_move)), \
                mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=racing(exclusive)):
            result = pp.crosscheck_postcheck(one["to"], one["from"], keep_path=str(self.root / "missing"))
        self.assertFalse(result["ok"])
        self.assertFalse(result["restored"])
        self.assertEqual(Path(one["from"]).read_text(), "the original has been recreated")
        self.assertTrue(Path(one["to"]).is_file())

    def test_existing_broken_symlink_is_never_replaced(self):
        one = self.entry("keep-link.txt")
        self.set_entries(one)
        link = Path(one["from"])
        target = self.root / "does-not-exist"
        link.symlink_to(target)
        result = pp.restore_dup_manifest(str(self.manifest))
        self.assertEqual(result["reason"], "complete_with_skips")
        self.assertEqual(result["skipped"][0]["reason"], "original_exists")
        self.assertEqual(os.readlink(link), str(target))
        self.assertTrue(Path(one["to"]).is_file())
        self.assertEqual(pp.restore_dup_manifest(str(self.manifest))["reason"], "already_restored")

    def test_late_destination_cannot_be_overwritten(self):
        one = self.entry("racing-writer.txt")
        self.set_entries(one)
        real_move = pp._rename_dup_restore_exclusive

        def another_writer_first(src, dst):
            Path(dst).write_text("another writer's data", encoding="utf-8")
            return real_move(src, dst)

        with mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=another_writer_first):
            result = pp.restore_dup_manifest(str(self.manifest))
        self.assertEqual(result["skipped"][0]["reason"], "original_exists")
        self.assertEqual(Path(one["from"]).read_text(encoding="utf-8"), "another writer's data")
        self.assertTrue(Path(one["to"]).is_file())
        self.assertEqual(result["actions"], [])

    def test_exclusive_move_unavailable_does_not_fall_back_to_unsafe_copy(self):
        one = self.entry("candidate.txt")
        self.set_entries(one)
        with mock.patch.object(pp, "_rename_dup_restore_exclusive",
                               side_effect=OSError(errno.EXDEV, "synthetic volume mismatch")), \
                mock.patch.object(pp.shutil, "move") as unsafe_move:
            result = pp.restore_dup_manifest(str(self.manifest))
        unsafe_move.assert_not_called()
        self.assertFalse(result["ok"])
        self.assertEqual(self.read_manifest()["restore_pending"], [0])
        self.assertTrue(Path(one["to"]).is_file())
        self.assertFalse(Path(one["from"]).exists())


if __name__ == "__main__":
    unittest.main()
