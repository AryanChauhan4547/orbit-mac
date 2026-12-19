"""v2.5.2 fail-closed safety + signed-installer verification tests.

Critical safety suite: unknown/corrupt safety state must BLOCK
destructive operations; read-only/report paths stay available.
Isolated synthetic data only.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, hardening, intelligence, perf_plus  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class FailClosedBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_fc_")
        self.sentinel = os.path.join(self.td, "emergency-disable")
        self.safe = os.path.join(self.td, "safe_mode.json")

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def blocked(self, cfg=None, env=None):
        return core.destructive_blocked_reason(
            cfg, env={} if env is None else env,
            sentinel_path=self.sentinel, safe_mode_path=self.safe)


class TestEmergencyFailClosed(FailClosedBase):
    def test_clear_state_allows(self):
        self.assertIsNone(self.blocked())
        self.assertIsNone(self.blocked({"ORBIT_EMERGENCY_DISABLE": 0}))
        self.assertFalse(core.is_emergency_disabled(
            {"ORBIT_EMERGENCY_DISABLE": 0}, sentinel_path=self.sentinel))

    def test_sentinel_blocks_even_with_bad_config(self):
        open(self.sentinel, "w").close()
        self.assertTrue(core.is_emergency_disabled(
            {"ORBIT_EMERGENCY_DISABLE": "banana"},
            sentinel_path=self.sentinel))
        self.assertEqual(self.blocked({"ORBIT_EMERGENCY_DISABLE": "banana"}),
                         "emergency_stop")

    def test_bad_config_value_fails_closed(self):
        self.assertTrue(core.is_emergency_disabled(
            {"ORBIT_EMERGENCY_DISABLE": "banana"},
            sentinel_path=self.sentinel))
        self.assertEqual(self.blocked({"PERF_PLUS_EMERGENCY_STOP": "maybe"}),
                         "safety_unverified:bad_cfg_flag")
        self.assertEqual(self.blocked(env={"PERF_PLUS_EMERGENCY_STOP": "?"}),
                         "safety_unverified:bad_env_flag")

    def test_intelligence_bad_flag_fails_closed(self):
        self.assertTrue(intelligence.emergency_stop_active(
            env={"PERF_PLUS_EMERGENCY_STOP": "banana"}))
        self.assertFalse(intelligence.emergency_stop_active(
            env={"PERF_PLUS_EMERGENCY_STOP": "0"}))

    def test_corrupt_safe_mode_blocks(self):
        with open(self.safe, "w") as fh:
            fh.write("{not json")
        self.assertTrue(hardening.safe_mode_active(self.safe))
        self.assertEqual(self.blocked(),
                         "safety_unverified:safe_mode_unreadable")
        with open(self.safe, "w") as fh:
            json.dump({"unexpected": True}, fh)
        self.assertTrue(hardening.safe_mode_active(self.safe))
        self.assertEqual(self.blocked(),
                         "safety_unverified:safe_mode_corrupt")
        with open(self.safe, "w") as fh:
            json.dump({"active": False}, fh)
        self.assertFalse(hardening.safe_mode_active(self.safe))
        self.assertIsNone(self.blocked())
        with open(self.safe, "w") as fh:
            json.dump({"active": True}, fh)
        self.assertEqual(self.blocked(), "safe_mode")


class TestJournalFailClosed(FailClosedBase):
    def test_corrupt_journal_kept_and_unresolved(self):
        journal = os.path.join(self.td, "journal.json")
        with open(journal, "w") as fh:
            fh.write("corrupt{")
        rec = hardening.journal_recover(journal)
        self.assertEqual(rec["status"], "journal_unreadable")
        self.assertGreater(rec["unresolved"], 0)
        self.assertTrue(os.path.exists(journal))

    @mock.patch.object(hardening, "macos_compatibility", lambda: {"supported": True, "version": "fixture"})
    def test_unresolved_entry_keeps_journal(self):
        journal = os.path.join(self.td, "journal.json")
        hardening.journal_begin("", "test", [
            {"from": os.path.join(self.td, "orig.txt"),
             "to": os.path.join(self.td, "missing-trash.txt")}],
            journal_path=journal)
        rec = hardening.journal_recover(journal)
        self.assertEqual(rec["status"], "recovery_incomplete")
        self.assertEqual(rec["unresolved"], 1)
        self.assertTrue(os.path.exists(journal))

    @mock.patch.object(hardening, "macos_compatibility", lambda: {"supported": True, "version": "fixture"})
    def test_resolved_journal_removed_and_restores(self):
        journal = os.path.join(self.td, "journal.json")
        moved = os.path.join(self.td, "trash.txt")
        original = os.path.join(self.td, "sub", "orig.txt")
        with open(moved, "w") as fh:
            fh.write("data")
        hardening.journal_begin("", "test", [
            {"from": original, "to": moved}], journal_path=journal)
        rec = hardening.journal_recover(journal)
        self.assertEqual(rec["recovered"], 1)
        self.assertEqual(rec["unresolved"], 0)
        self.assertTrue(os.path.exists(original))
        self.assertFalse(os.path.exists(journal))


class TestCrosscheckFailClosed(FailClosedBase):
    def mkfile(self, rel="cache/old.bin", data=b"x" * 64):
        path = os.path.join(self.td, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        old = time.time() - 7200
        os.utime(path, (old, old))
        return path

    def gate(self, path, **kw):
        kw.setdefault("home", self.td)
        kw.setdefault("open_fn", lambda p: False)
        return perf_plus.crosscheck_removal(path, scope="cache", **kw)

    def test_emergency_sentinel_blocks_removal(self):
        p = self.mkfile()
        with mock.patch.object(core, "EMERGENCY_DISABLE_FILE",
                               self.sentinel):
            open(self.sentinel, "w").close()
            # destructive_blocked_reason defaults bind at def time;
            # patch the function perf_plus resolves via core module.
            with mock.patch.object(
                    core, "destructive_blocked_reason",
                    return_value="emergency_stop"):
                res = self.gate(p)
        self.assertFalse(res["ok"])
        self.assertTrue(res["skip_reason"].startswith(
            "destructive_blocked:"))
        self.assertTrue(os.path.exists(p))

    def test_hash_failure_blocks(self):
        p = self.mkfile()
        res = self.gate(p, hash_fn=lambda path: None)
        self.assertFalse(res["ok"])
        self.assertEqual(res["skip_reason"], "identity_hash_unavailable")
        self.assertTrue(os.path.exists(p))

    def test_open_check_unavailable_blocks(self):
        p = self.mkfile()
        res = perf_plus.crosscheck_removal(
            p, scope="cache", home=self.td, open_fn=lambda path: None)
        self.assertFalse(res["ok"])
        self.assertEqual(res["skip_reason"], "open_check_unavailable")

    def test_unreadable_project_dir_is_protected(self):
        proj = os.path.join(self.td, "proj")
        os.makedirs(proj)
        with mock.patch.object(os, "listdir",
                               side_effect=PermissionError("denied")):
            self.assertTrue(perf_plus._is_project_dir(proj))


class TestSubsystemOwnGate(FailClosedBase):
    def test_ram_guard_blocked_never_quits(self):
        with mock.patch.object(perf_plus, "_destructive_blocked",
                               return_value="emergency_stop"):
            res = perf_plus.ram_guard_cycle(
                now=time.time(), processes={"top_coalitions": []},
                cfg={}, state_path=os.path.join(self.td, "s.json"),
                allowlist_path=os.path.join(self.td, "a.json"),
                idle_state_path=os.path.join(self.td, "i.json"))
        self.assertFalse(any(a.startswith(("ram_guard_quit:", "ram_guard_quit_requested:"))
                             for a in res.get("actions") or []))

    def test_security_blocked_never_quarantines(self):
        baseline = os.path.join(self.td, "baseline.json")
        with open(baseline, "w") as fh:
            json.dump({"created_epoch": 1, "last_heavy_epoch": 1,
                       "items": [], "alerted": {},
                       "pending_approvals": []}, fh)
        kills = []
        with mock.patch.object(perf_plus, "_destructive_blocked",
                               return_value="safe_mode"):
            res = perf_plus.security_guard_cycle(
                now=time.time(), cfg={}, snapshot=[],
                baseline_path=baseline, home=self.td,
                kill_fn=lambda pid, sig: kills.append(pid) or True)
        self.assertEqual(kills, [])
        self.assertEqual(res.get("quarantined") or [], [])


class TestSignedInstaller(unittest.TestCase):
    def run_verify(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(REPO, "scripts",
                                          "verify-release.py"), *args],
            capture_output=True, text=True, timeout=60)

    def test_repo_payload_manifest_verifies(self):
        manifest = os.path.join(REPO, "orbit-manifest.json")
        if not os.path.exists(manifest):
            self.skipTest("manifest generated at release freeze")
        res = self.run_verify("--manifest", manifest,
                              "--payload-root", REPO)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_tampered_manifest_rejected(self):
        td = tempfile.mkdtemp(prefix="orbit_sig_")
        try:
            manifest = os.path.join(td, "m.json")
            with open(manifest, "w") as fh:
                json.dump({"version": "9.9.9", "artifact": "payload",
                           "sha256": "0" * 64, "files": {"x": "0" * 64},
                           "signature_hex": "00" * 64}, fh)
            res = self.run_verify("--manifest", manifest,
                                  "--payload-root", td)
            self.assertNotEqual(res.returncode, 0)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_installer_refuses_unsigned_tree(self):
        td = tempfile.mkdtemp(prefix="orbit_inst_")
        try:
            env = dict(os.environ, HOME=td)
            res = subprocess.run(
                ["bash", os.path.join(REPO, "scripts", "install.sh"),
                 "--dry-run", "--manifest",
                 os.path.join(td, "missing.json")],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("verification failed",
                          res.stdout + res.stderr)
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_installer_refuses_downgrade(self):
        td = tempfile.mkdtemp(prefix="orbit_down_")
        try:
            share = os.path.join(td, ".local/share/sys-optimizer")
            os.makedirs(share)
            with open(os.path.join(share, "installed-version.txt"),
                      "w") as fh:
                fh.write("9.9.9\n")
            env = dict(os.environ, HOME=td)
            res = subprocess.run(
                ["bash", os.path.join(REPO, "scripts", "install.sh"),
                 "--dry-run", "--no-launchd"],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing downgrade", res.stdout + res.stderr)
        finally:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
