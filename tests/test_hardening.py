"""Production hardening tests: synthetic data only."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sys_optimizer import hardening as h  # noqa: E402


class JournalTest(unittest.TestCase):
    @mock.patch.object(h, "macos_compatibility", lambda: {"supported": True, "version": "fixture"})
    def test_interrupted_transaction_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            original = os.path.join(d, "orig.txt")
            moved = os.path.join(d, "trash.txt")
            with open(moved, "w") as fh: fh.write("data")
            journal = os.path.join(d, "journal.json")
            h.journal_begin(original, "dup_clean",
                            [{"from": original, "to": moved}], journal)
            r = h.journal_recover(journal)
            self.assertEqual(r["recovered"], 1)
            self.assertTrue(os.path.isfile(original))
            self.assertFalse(os.path.exists(journal))

    def test_no_journal_noop(self):
        self.assertEqual(h.journal_recover("/nonexistent/j.json")["recovered"], 0)


class QuarantineTest(unittest.TestCase):
    def test_vault_noexec_and_restore(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "evil.sh")
            with open(src, "w") as fh: fh.write("#!/bin/sh\n")
            os.chmod(src, 0o755)
            vault = os.path.join(d, "vault")
            r = h.quarantine_file(src, "miner_pattern", vault)
            self.assertTrue(r["ok"])
            mode = os.stat(r["quarantined"]).st_mode
            self.assertFalse(mode & 0o111)  # no execute bits
            back = h.quarantine_restore(r["quarantined"] + ".meta.json")
            self.assertTrue(back["ok"])
            self.assertTrue(os.path.isfile(src))


class CoverageTest(unittest.TestCase):
    def test_transparent_coverage(self):
        r = h.coverage_report(["a", "b"], ["c"], ["d"])
        self.assertEqual(r["coverage_pct"], 50.0)
        self.assertFalse(r["complete_claim_allowed"])


class UpdateVerifyTest(unittest.TestCase):
    def test_sha256_and_signature_required(self):
        with tempfile.TemporaryDirectory() as d:
            art = os.path.join(d, "Orbit.dmg")
            with open(art, "wb") as fh: fh.write(b"fake-dmg")
            digest = hashlib.sha256(b"fake-dmg").hexdigest()
            # wrong hash rejected even before signature
            r = h.verify_release({"version": "2.3.0", "artifact": "Orbit.dmg",
                                  "sha256": "0" * 64, "signature_hex": "00" * 64}, art)
            self.assertEqual(r["reason"], "sha256_mismatch")
            # right hash, bad signature rejected
            r = h.verify_release({"version": "2.3.0", "artifact": "Orbit.dmg",
                                  "sha256": digest, "signature_hex": "00" * 64}, art)
            self.assertEqual(r["reason"], "signature_invalid")

    def test_ed25519_rejects_garbage(self):
        self.assertFalse(h.ed25519_verify(b"\x00" * 32, b"msg", b"\x00" * 64))
        self.assertFalse(h.ed25519_verify(b"short", b"msg", b"\x00" * 64))


class BenchmarkTest(unittest.TestCase):
    def test_regression_detected(self):
        r = h.benchmark_regression({"cycle_ms": 100}, {"cycle_ms": 150})
        self.assertFalse(r["ok"])
        self.assertTrue(h.benchmark_regression({"a": 100}, {"a": 110})["ok"])


class NotificationTest(unittest.TestCase):
    def test_dedup_cooldown_critical_bypass(self):
        d = h.NotificationDeduper(cooldown_sec=1800)
        self.assertTrue(d.should_send("ram", "high", 0)["send"])
        self.assertFalse(d.should_send("ram", "high", 60)["send"])
        self.assertTrue(d.should_send("ram", "critical", 120)["send"])
        self.assertTrue(d.should_send("ram", "high", 4000)["send"])


class SafeModeTest(unittest.TestCase):
    def test_safe_mode_and_macos_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "safe.json")
            self.assertFalse(h.safe_mode_active(p))
            h.safe_mode_activate("test", p)
            self.assertTrue(h.safe_mode_active(p))
        self.assertEqual(h.macos_compatibility("12.0")["mode"], "safe_mode")
        self.assertEqual(h.macos_compatibility("15.2")["mode"], "normal")


if __name__ == "__main__":
    unittest.main()
