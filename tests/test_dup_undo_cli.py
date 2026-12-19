"""User-facing duplicate undo has a read-only preview and a narrowly scoped apply."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from sys_optimizer import cli, perf_plus as pp


class DuplicateUndoCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.share = self.home / ".local" / "share"
        self.undo = self.share / "sys-optimizer" / "dev-cache-undo"
        self.undo.mkdir(parents=True)
        self.manifest = self.undo / pp.DUP_INCIDENT_MANIFESTS[0]
        self.src = self.home / "staged"
        self.dst = self.home / "restored"
        self.src.write_text("synthetic entry", encoding="utf-8")
        self.manifest.write_text(json.dumps({
            "moved": [{"from": str(self.dst), "to": str(self.src)}]}), encoding="utf-8")

    def run_cli(self, *flags, direct=False):
        env = {"HOME": str(self.home), "PATH": os.defpath, "ORBIT_PYTHON": sys.executable,
               "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
        command = ([shutil.which("zsh"), str(ROOT / "bin/sys-auto-optimize")]
                   if shutil.which("zsh") and not direct else [sys.executable, "-B", "-m", "sys_optimizer.cli"])
        result = subprocess.run([*command, "--dup-undo", "--json", *flags], env=env,
                                cwd=self.home, capture_output=True, text=True, timeout=20)
        return result.returncode, json.loads(result.stdout)

    def test_dry_run_reads_manifest_without_moving_or_writing_anything(self):
        names = set(self.home.rglob("*"))
        text, mtime = self.manifest.read_bytes(), self.manifest.stat().st_mtime_ns
        rc, out = self.run_cli("--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.src.is_file())
        self.assertFalse(self.dst.exists())
        self.assertEqual(set(self.home.rglob("*")), names)
        self.assertEqual((self.manifest.read_bytes(), self.manifest.stat().st_mtime_ns), (text, mtime))
        self.assertTrue(out["dry_run"])
        self.assertFalse(out["ran"])
        self.assertEqual(out["actions"], [])
        self.assertEqual(out["results"][0]["result"]["pending"], 1)

    def test_apply_does_not_start_optimizer_or_open_its_database(self):
        # Refuse entry to any unrelated subsystem, including on a broken implementation.
        with mock.patch.object(cli, "SHARE_DIR", str(self.share)), \
                mock.patch.object(cli, "LOCK_FILE", str(self.share / "sys-optimizer.lock")), \
                mock.patch.object(cli, "load_config", return_value={}), \
                mock.patch.object(cli, "open_writer_db", side_effect=AssertionError("wrong route")), \
                mock.patch.object(cli, "_startup_journal_recovery", side_effect=AssertionError("wrong route")), \
                mock.patch.object(pp, "dup_restore_cycle", return_value={"ok": False, "results": []}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(cli.main(["--dup-undo", "--json"]), 0)

    def test_actual_apply_restores_once_without_optimizer_files(self):
        rc, out = self.run_cli()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["actions"], ["dup_restore:1files"])
        self.assertEqual(self.dst.read_text(), "synthetic entry")
        self.assertFalse(self.src.exists())
        rc, second = self.run_cli()
        self.assertEqual(rc, 0, second)
        self.assertEqual(second["actions"], [])
        # Only the undo journal and the shared single-writer lock are expected.
        files = {p for p in self.share.rglob("*") if p.is_file()}
        self.assertEqual(files, {self.manifest, self.share / "sys-optimizer.lock"})

    def test_unreadable_manifest_returns_failure_and_does_not_move(self):
        self.manifest.write_text("not a json document", encoding="utf-8")
        for flags in (("--dry-run",), ()):
            rc, out = self.run_cli(*flags)
            self.assertNotEqual(rc, 0, out)
            self.assertFalse(out["ok"])
            self.assertEqual(out["results"][0]["result"]["reason"], "manifest_unreadable")
            self.assertTrue(self.src.is_file())

    def test_declined_overwrite_remains_incomplete_after_a_repeat(self):
        self.dst.write_text("new original", encoding="utf-8")
        for _ in range(2):
            rc, out = self.run_cli()
            self.assertNotEqual(rc, 0, out)
            self.assertFalse(out["ok"])
            self.assertEqual(out["actions"], [])
        self.assertEqual(self.dst.read_text(), "new original")
        self.assertTrue(self.src.is_file())

    @unittest.skipUnless(shutil.which("zsh"), "requires the production zsh launcher")
    def test_background_zsh_lock_blocks_wrapper_and_direct_invocation(self):
        lockfile = self.share / "sys-optimizer.lock"
        lockfile.touch()
        hold = ('zmodload zsh/system || exit 2; '
                'zsystem flock -t 0 -f fd "$1" || exit 3; '
                'print -r -- READY; read -r line; zsystem flock -u "$fd"')
        with subprocess.Popen([shutil.which("zsh"), "-fc", hold, "holder", str(lockfile)],
                              cwd=self.home, env={"HOME": str(self.home), "PATH": os.defpath},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as holder:
            try:
                self.assertTrue(select.select([holder.stdout], [], [], 4)[0], "lock not ready")
                self.assertEqual(holder.stdout.readline().strip(), "READY")
                for direct in (False, True):
                    rc, out = self.run_cli(direct=direct)
                    self.assertNotEqual(rc, 0, out)
                    self.assertEqual(out["reason"], "lock_busy")
                    self.assertTrue(self.src.is_file())
                    self.assertFalse(self.dst.exists())
            finally:
                holder.communicate(input="release\n", timeout=5)

    def test_darwin_uses_a_single_posix_lock_not_a_second_overlapping_lock(self):
        # macOS merges flock and POSIX record locks; acquiring both could conflict
        # with our own zsh parent. This dispatch test is not a real macOS lock test.
        for wrapper in ("0", "1"):
            with self.subTest(wrapper=wrapper), \
                    mock.patch.dict(os.environ, {"SYSOPT_FLOCK_HELD": wrapper}), \
                    mock.patch.object(sys, "platform", "darwin"), \
                    mock.patch.object(cli, "SHARE_DIR", str(self.share)), \
                    mock.patch.object(cli, "LOCK_FILE", str(self.share / "sys-optimizer.lock")), \
                    mock.patch.object(cli, "load_config", return_value={}), \
                    mock.patch.object(fcntl, "lockf", wraps=fcntl.lockf) as posix, \
                    mock.patch.object(fcntl, "flock", side_effect=AssertionError("second lock")), \
                    mock.patch.object(pp, "dup_restore_cycle", return_value={"ok": True}), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--dup-undo", "--json"]), 0)
                self.assertEqual(posix.call_count, 1 if wrapper == "0" else 0)

    def test_busy_undo_returns_failure_and_leaves_staged_entry_alone(self):
        lockfile = self.share / "sys-optimizer.lock"
        with lockfile.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rc, out = self.run_cli()
        self.assertNotEqual(rc, 0, out)
        self.assertFalse(out["ok"])
        self.assertEqual(out["reason"], "lock_busy")
        self.assertTrue(self.src.is_file())
        self.assertFalse(self.dst.exists())


if __name__ == "__main__":
    unittest.main()
