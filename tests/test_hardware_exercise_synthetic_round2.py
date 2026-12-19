"""Round-2 hardware-exercise-style tests -- VM SYNTHETIC ONLY.

These exercise the safety mechanisms end-to-end in sequence (sentinel
toggled mid-flight, gate -> trash -> post-check -> second scan,
quarantine -> vault -> undo-manifest restore, interrupted journal ->
recovery -> re-recovery, backup dry-run -> rollback -> tamper abort,
notification bursts across one-shot processes) using isolated temp
dirs on the Linux VM. They are NOT Mac hardware evidence: no battery,
thermal, GPU, LaunchAgent, Trash, or notification-centre behaviour on
Aryan's Mac is proven here. Real-hardware partials stay open until
measured on the Mac / in the 7-day evaluation.
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "src")))
from sys_optimizer import backup, cli, core, hardening, perf_plus as pp  # noqa: E402


class SyntheticBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_hwex_")
        self.sentinel = os.path.join(self.td, "emergency-disable")
        self.safe = os.path.join(self.td, "safe_mode.json")
        self.now = time.time()
        # Route the removal gate's destructive check at temp state so
        # no real HOME sentinel / safe-mode file is ever consulted.
        real = core.destructive_blocked_reason
        patcher = mock.patch.object(
            core, "destructive_blocked_reason",
            lambda cfg=None, env=None, **kw: real(
                cfg, env={} if env is None else env,
                sentinel_path=self.sentinel, safe_mode_path=self.safe, **kw))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        # Quarantine vault files are read-only; make tree removable.
        for cur, dirs, files in os.walk(self.td):
            for name in files:
                try:
                    os.chmod(os.path.join(cur, name), 0o600)
                except OSError:
                    pass
        shutil.rmtree(self.td, ignore_errors=True)

    def mkfile(self, rel, data=b"x" * 4096, age=7200):
        path = os.path.join(self.td, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        t = self.now - age
        os.utime(path, (t, t))
        return path

    def gate(self, path, **kw):
        kw.setdefault("home", self.td)
        kw.setdefault("open_fn", lambda p: False)
        kw.setdefault("now", self.now)
        return pp.crosscheck_removal(path, **kw)


class EmergencySentinelExercise(SyntheticBase):
    def test_sentinel_appearing_mid_sequence_blocks_removal(self):
        keep = self.mkfile("keep.bin")
        dup = self.mkfile("dup.bin")
        digest = hashlib.sha256(b"x" * 4096).hexdigest()
        ok = self.gate(dup, expected_hash=digest, keep_path=keep)
        self.assertTrue(ok["ok"], ok)
        # Sentinel lands after the scan, before the removal attempt:
        # the gate re-checks at removal time and must block.
        open(self.sentinel, "w").close()
        blocked = self.gate(dup, expected_hash=digest, keep_path=keep)
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["skip_reason"],
                         "destructive_blocked:emergency_stop")
        self.assertTrue(os.path.isfile(dup))
        # Sentinel cleared -> gate clears again (no latch-up).
        os.remove(self.sentinel)
        self.assertTrue(self.gate(dup, expected_hash=digest,
                                  keep_path=keep)["ok"])

    def test_corrupt_safe_mode_blocks_then_valid_clear_allows(self):
        dup = self.mkfile("dup.bin")
        with open(self.safe, "w") as fh:
            fh.write("{corrupt")
        res = self.gate(dup)
        self.assertFalse(res["ok"])
        self.assertTrue(res["skip_reason"].startswith(
            "destructive_blocked:safety_unverified"), res)
        with open(self.safe, "w") as fh:
            json.dump({"active": True, "reason": "exercise"}, fh)
        self.assertEqual(self.gate(dup)["skip_reason"],
                         "destructive_blocked:safe_mode")
        with open(self.safe, "w") as fh:
            json.dump({"active": False}, fh)
        self.assertTrue(self.gate(dup, keep_path=self.mkfile("independent-keep.bin"))["ok"])

    def test_cli_pause_gate_full_sequence(self):
        # Simulated supported-macOS + temp sentinel/safe-mode: the CLI
        # pause gate must pause on sentinel, then on safe mode, then
        # clear. (macOS support is stubbed: VM synthetic, not a Mac.)
        real_emerg = core.is_emergency_disabled
        real_safe = hardening.safe_mode_active
        with mock.patch.dict(os.environ), \
                mock.patch.object(
                    core, "is_emergency_disabled",
                    lambda cfg=None: real_emerg(
                        cfg, sentinel_path=self.sentinel)), \
                mock.patch.object(
                    hardening, "safe_mode_active",
                    lambda: real_safe(self.safe)), \
                mock.patch.object(
                    hardening, "macos_compatibility",
                    lambda: {"supported": True}):
            os.environ.pop("PERF_PLUS_EMERGENCY_STOP", None)
            os.environ.pop("ORBIT_EMERGENCY_DISABLE", None)
            self.assertFalse(cli._auto_actions_paused({})["paused"])
            open(self.sentinel, "w").close()
            paused = cli._auto_actions_paused({})
            self.assertTrue(paused["paused"] and paused["emergency_stop"])
            os.remove(self.sentinel)
            hardening.safe_mode_activate("exercise", path=self.safe)
            paused = cli._auto_actions_paused({})
            self.assertTrue(paused["paused"] and paused["safe_mode"])
            with open(self.safe, "w") as fh:
                json.dump({"active": False}, fh)
            self.assertFalse(cli._auto_actions_paused({})["paused"])


class RemovalGateExercise(SyntheticBase):
    def test_gate_trash_postcheck_second_scan_finds_nothing(self):
        data = b"duplicate-payload" * 512
        keep = self.mkfile("photos/keep.bin", data)
        dup = self.mkfile("downloads/dup.bin", data)
        digest = hashlib.sha256(data).hexdigest()
        res = self.gate(dup, expected_size=len(data),
                        expected_hash=digest, keep_path=keep)
        self.assertTrue(res["ok"], res)
        trash = os.path.join(self.td, "trash", "dup.bin")
        os.makedirs(os.path.dirname(trash))
        shutil.move(dup, trash)  # Trash+undo staging, never unlink
        post = pp.crosscheck_postcheck(trash, dup, keep_path=keep)
        self.assertTrue(post["ok"] and not post["restored"])
        # Second scan: nothing left to remove, keep copy intact.
        again = self.gate(dup, expected_hash=digest, keep_path=keep)
        self.assertFalse(again["ok"])
        self.assertEqual(again["skip_reason"], "missing_or_symlink")
        with open(keep, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest)

    def test_postcheck_failure_auto_restores(self):
        dup = self.mkfile("dup.bin")
        trash = os.path.join(self.td, "trash.bin")
        shutil.move(dup, trash)
        missing_keep = os.path.join(self.td, "gone.bin")
        post = pp.crosscheck_postcheck(trash, dup, keep_path=missing_keep)
        self.assertFalse(post["ok"])
        self.assertTrue(post["restored"])
        self.assertTrue(os.path.isfile(dup))

    def test_project_worktree_parent_is_protected(self):
        # Linked-worktree marker is a .git FILE, not a directory.
        self.mkfile("proj/.git", b"gitdir: /elsewhere/.git/worktrees/x")
        dup = self.mkfile("proj/build/dup.bin")
        keep = self.mkfile("keep.bin")
        res = self.gate(dup, keep_path=keep)
        self.assertFalse(res["ok"])
        self.assertEqual(res["skip_reason"], "protected:project_parent")
        self.assertTrue(os.path.isfile(dup))

    def test_keep_copy_scheduled_or_changed_blocks(self):
        data = b"y" * 2048
        keep = self.mkfile("keep.bin", data)
        dup = self.mkfile("dup.bin", data)
        digest = hashlib.sha256(data).hexdigest()
        res = self.gate(dup, expected_hash=digest, keep_path=keep,
                        scheduled_paths=(keep,))
        self.assertEqual(res["skip_reason"], "keep_copy_scheduled")
        # Keep copy mutated after scan: hash no longer matches.
        with open(keep, "wb") as fh:
            fh.write(b"z" * 2048)
        res = self.gate(dup, expected_hash=digest, keep_path=keep)
        self.assertEqual(res["skip_reason"], "keep_copy_hash_mismatch")
        self.assertTrue(os.path.isfile(dup))

    def test_recent_open_and_symlink_all_block(self):
        keep = self.mkfile("keep.bin")
        recent = self.mkfile("recent.bin", age=60)
        self.assertEqual(self.gate(recent, keep_path=keep)["skip_reason"],
                         "recently_modified")
        dup = self.mkfile("dup.bin")
        res = pp.crosscheck_removal(dup, home=self.td, now=self.now,
                                    keep_path=keep,
                                    open_fn=lambda p: True)
        self.assertEqual(res["skip_reason"], "open_by_process")
        link = os.path.join(self.td, "link.bin")
        os.symlink(keep, link)
        self.assertEqual(self.gate(link, keep_path=keep)["skip_reason"],
                         "missing_or_symlink")


class QuarantineExercise(SyntheticBase):
    def test_large_executable_quarantine_and_restore(self):
        data = (b"#!/bin/sh\necho synthetic\n" * 8192)[:2 * 1024 * 1024]
        src = self.mkfile("evil.sh", data)
        os.chmod(src, 0o755)
        vault = os.path.join(self.td, "vault")
        res = hardening.quarantine_file(src, "exercise", vault)
        self.assertTrue(res["ok"], res)
        self.assertFalse(os.path.exists(src))
        mode = os.stat(res["quarantined"]).st_mode
        self.assertFalse(mode & 0o111)  # no execute bits in vault
        self.assertEqual(res["sha256"],
                         hashlib.sha256(data).hexdigest())
        back = hardening.quarantine_restore(
            res["quarantined"] + ".meta.json")
        self.assertTrue(back["ok"], back)
        with open(src, "rb") as fh:
            self.assertEqual(fh.read(), data)

    def test_restore_refuses_clobber_and_tamper(self):
        src = self.mkfile("a.bin", b"original")
        vault = os.path.join(self.td, "vault")
        res = hardening.quarantine_file(src, "exercise", vault)
        self.assertTrue(res["ok"])
        with open(src, "wb") as fh:  # original recreated meanwhile
            fh.write(b"newer")
        back = hardening.quarantine_restore(
            res["quarantined"] + ".meta.json")
        self.assertEqual(back, {"ok": False, "reason": "original_exists"})
        with open(src, "rb") as fh:
            self.assertEqual(fh.read(), b"newer")  # never clobbered
        # Tampered vault copy: integrity check refuses restore.
        src2 = self.mkfile("b.bin", b"payload-b")
        res2 = hardening.quarantine_file(src2, "exercise", vault)
        os.chmod(res2["quarantined"], 0o600)
        with open(res2["quarantined"], "wb") as fh:
            fh.write(b"tampered!")
        back2 = hardening.quarantine_restore(
            res2["quarantined"] + ".meta.json")
        self.assertEqual(back2["reason"], "integrity_mismatch")
        self.assertFalse(os.path.exists(src2))

    def test_security_move_to_vault_then_undo_manifest_restores(self):
        original = self.mkfile("LaunchAgents/evil.plist", b"<plist/>")
        trash = os.path.join(self.td, "trash", "evil.plist")
        os.makedirs(os.path.dirname(trash))
        shutil.move(original, trash)
        manifest = os.path.join(self.td, "undo.json")
        moved = [{"from": original, "to": trash, "name": "evil.plist",
                  "reason": "security"}]
        with open(manifest, "w") as fh:
            json.dump({"moved": moved}, fh)
        vault = os.path.join(self.td, "vault")
        actions = cli._quarantine_security_moves(
            {"moved": moved, "undo_manifest": manifest}, vault_dir=vault)
        self.assertEqual(actions, ["sec_vault:evil.plist"])
        self.assertTrue(moved[0]["to"].startswith(vault))
        with open(manifest) as fh:
            self.assertEqual(json.load(fh)["moved"][0]["to"],
                             moved[0]["to"])  # undo rewritten to vault
        restored = pp.restore_dup_manifest(manifest)
        self.assertTrue(restored["ok"], restored)
        with open(original, "rb") as fh:
            self.assertEqual(fh.read(), b"<plist/>")
        # Undo runs once only.
        again = pp.restore_dup_manifest(manifest)
        self.assertEqual(again["reason"], "already_restored")


class RollbackExercise(SyntheticBase):
    @mock.patch.object(hardening, "macos_compatibility", lambda: {"supported": True, "version": "fixture"})
    def test_journal_partial_recovery_then_completion(self):
        journal = os.path.join(self.td, "journal.json")
        orig1 = os.path.join(self.td, "sub", "one.txt")
        trash1 = self.mkfile("trash-one.txt", b"one")
        orig2 = self.mkfile("two.txt", b"two")  # already in place
        orig3 = os.path.join(self.td, "three.txt")
        trash3 = os.path.join(self.td, "trash-three.txt")  # missing
        hardening.journal_begin("", "exercise", [
            {"from": orig1, "to": trash1},
            {"from": orig2, "to": os.path.join(self.td, "trash-two")},
            {"from": orig3, "to": trash3}], journal_path=journal)
        rec = hardening.journal_recover(journal)
        self.assertEqual(rec["status"], "recovery_incomplete")
        self.assertEqual((rec["recovered"], rec["unresolved"]), (1, 1))
        self.assertTrue(os.path.isfile(orig1))
        self.assertTrue(os.path.exists(journal))  # kept while unresolved
        with open(trash3, "wb") as fh:  # missing copy turns up
            fh.write(b"three")
        rec2 = hardening.journal_recover(journal)
        self.assertEqual(rec2["status"], "rolled_back")
        self.assertEqual(rec2["unresolved"], 0)
        self.assertFalse(os.path.exists(journal))
        with open(orig3, "rb") as fh:
            self.assertEqual(fh.read(), b"three")

    def _backup_fixture(self, items, files):
        """Snapshot under temp BACKUPS_DIR with temp restore targets."""
        backups = os.path.join(self.td, "backups")
        snap = os.path.join(backups, "snap-exercise")
        os.makedirs(os.path.join(snap, "files"), exist_ok=True)
        for rel, data in files.items():
            dest = os.path.join(snap, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
        with open(os.path.join(snap, "manifest.json"), "w") as fh:
            json.dump({"backup_id": "snap-exercise", "epoch": 1,
                       "created_at": "synthetic", "items": items}, fh)
        return backups

    def _patched_backup(self, backups, target):
        return mock.patch.multiple(
            backup,
            BACKUPS_DIR=backups, HOME=self.td,
            CONF_FILE=target,
            SYSOPT_BIN=os.path.join(self.td, "bin", "sys-auto-optimize"),
            SYSOPT_SYMLINK=os.path.join(self.td, "bin", "sysopt"),
            ORBIT_SYMLINK=os.path.join(self.td, "bin", "orbit"),
            DOCKER_WRAPPER=os.path.join(self.td, "bin", "docker"),
            LAUNCHAGENT_PLIST=os.path.join(self.td, "agent.plist"),
            RUNTIME_CONF=os.path.join(self.td, "runtime.conf"),
            LOG_FILE=os.path.join(self.td, "orbit.log"),
            LOCAL_LIB_PKG=os.path.join(self.td, "lib", "sys_optimizer"),
            run_cmd=lambda argv, timeout=2.0: (0, "", ""))

    def test_backup_dry_run_then_rollback_restores_mode(self):
        target = self.mkfile("config/sys-optimizer.conf", b"NEW=1\n")
        payload = b"OLD=1\n"
        backups = self._backup_fixture(
            [{"name": "sys-optimizer.conf", "kind": "file",
              "original_path": target,
              "backup_relpath": "files/conf",
              "sha256": hashlib.sha256(payload).hexdigest(),
              "mode": "0o640"}],
            {"files/conf": payload})
        with self._patched_backup(backups, target):
            dry = backup.rollback_backup("snap-exercise", dry_run=True)
            self.assertTrue(dry["ok"] and dry["dry_run"], dry)
            with open(target, "rb") as fh:
                self.assertEqual(fh.read(), b"NEW=1\n")  # zero writes
            res = backup.rollback_backup("snap-exercise")
        self.assertTrue(res["ok"], res)
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), payload)
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o640)

    def test_backup_tamper_and_disallowed_target_abort(self):
        target = self.mkfile("config/sys-optimizer.conf", b"KEEP=1\n")
        backups = self._backup_fixture(
            [{"name": "sys-optimizer.conf", "kind": "file",
              "original_path": target,
              "backup_relpath": "files/conf",
              "sha256": hashlib.sha256(b"expected").hexdigest(),
              "mode": "0o644"}],
            {"files/conf": b"tampered"})
        with self._patched_backup(backups, target):
            res = backup.rollback_backup("snap-exercise")
        self.assertFalse(res["ok"])
        self.assertIn("SHA-256 mismatch", res["error"])
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"KEEP=1\n")  # untouched
        # Manifest pointing outside the allowlist aborts before writes.
        backups2 = self._backup_fixture(
            [{"name": "evil", "kind": "file",
              "original_path": os.path.join(self.td, "elsewhere.txt"),
              "backup_relpath": "files/conf",
              "sha256": hashlib.sha256(b"x").hexdigest(),
              "mode": "0o644"}],
            {"files/conf": b"x"})
        with self._patched_backup(backups2, target):
            res2 = backup.rollback_backup("snap-exercise")
        self.assertFalse(res2["ok"])
        self.assertIn("Disallowed restore target", res2["error"])

    def test_backup_symlink_rollback_refuses_non_symlink(self):
        target = self.mkfile("config/sys-optimizer.conf", b"KEEP=1\n")
        link = os.path.join(self.td, "bin", "sysopt")
        os.makedirs(os.path.dirname(link))
        with open(link, "w") as fh:  # regular file at symlink target
            fh.write("not a link")
        backups = self._backup_fixture(
            [{"name": "sysopt", "kind": "symlink",
              "original_path": link, "backup_relpath": None,
              "symlink_target": "sys-auto-optimize"}],
            {})
        with self._patched_backup(backups, target):
            res = backup.rollback_backup("snap-exercise")
        self.assertFalse(res["ok"])
        self.assertIn("Refusing to replace non-symlink", res["error"])
        with open(link) as fh:
            self.assertEqual(fh.read(), "not a link")


class NotificationDedupExercise(SyntheticBase):
    def test_burst_of_100_sends_once_critical_always(self):
        deduper = hardening.NotificationDeduper(cooldown_sec=1800)
        sends = [deduper.should_send("culprit:Safari", "high", 1000 + i)
                 for i in range(100)]
        self.assertEqual(sum(1 for s in sends if s["send"]), 1)
        self.assertEqual(sends[-1]["grouped_count"], 100)
        crit = [deduper.should_send("culprit:Safari", "critical", 1100 + i)
                for i in range(3)]
        self.assertTrue(all(s["send"] for s in crit))
        # Different culprit is a different key; cooldown expiry resends.
        self.assertTrue(deduper.should_send(
            "culprit:ChatGPT", "high", 1200)["send"])
        self.assertTrue(deduper.should_send(
            "culprit:Safari", "high", 1102 + 1800)["send"])  # critical reset clock

    def test_persisted_dedup_across_one_shot_processes(self):
        state = os.path.join(self.td, "notification_dedup.json")
        sent = []
        clock = [10_000.0]
        def notify(severity="high"):
            # Fresh fn per call = fresh one-shot cycle process; only
            # the persisted state file carries dedup memory.
            return cli._deduped_notify_fn(
                "ram_guard", severity,
                send_fn=lambda t, b: sent.append((t, b)) or True,
                state_path=state, now_fn=lambda: clock[0],
                cooldown_sec=1800)
        self.assertTrue(notify()("Orbit", "Safari using 2290 MB"))
        clock[0] += 300  # next 5-min cycle, changed MB count
        self.assertFalse(notify()("Orbit", "Safari using 2310 MB"))
        self.assertTrue(notify()("Orbit", "ChatGPT using 1820 MB"))
        self.assertTrue(notify("critical")("Orbit", "Safari using 2400 MB"))
        clock[0] += 1800  # cooldown over
        self.assertTrue(notify()("Orbit", "Safari using 2500 MB"))
        self.assertEqual(len(sent), 4)

    def test_corrupt_dedup_state_fails_open(self):
        state = os.path.join(self.td, "notification_dedup.json")
        with open(state, "w") as fh:
            fh.write("{corrupt")
        sent = []
        notify = cli._deduped_notify_fn(
            "security", "high",
            send_fn=lambda t, b: sent.append((t, b)) or True, state_path=state,
            now_fn=lambda: 50_000.0)
        self.assertTrue(notify("Orbit", "hard signal"))
        self.assertEqual(len(sent), 1)


if __name__ == "__main__":
    unittest.main()
