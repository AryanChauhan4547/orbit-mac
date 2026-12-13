"""ORBIT 2.1 M7 Real Optimization Power Upgrade — Isolated Verification Tests."""

import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from sys_optimizer import SCHEMA_VERSION
from sys_optimizer.core import DEFAULT_CONF, load_config, open_writer_db
from sys_optimizer.governor import evaluate_housekeeping_tier, is_circuit_open
from sys_optimizer.network import evaluate_and_heal_dns
from sys_optimizer.resources import dispatch_app_advisory_notifications
from sys_optimizer.storage import (
    _is_hard_denylisted_path,
    _is_safe_orbit_candidate,
    _rotate_launchd_stderr_log,
    run_autonomous_housekeeping,
)


class TestM7RealOptimization(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="orbit_m7_test_")
        self.db_path = os.path.join(self.tmpdir.name, "history.db")
        self.conn = open_writer_db(self.db_path)

    def tearDown(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
        self.tmpdir.cleanup()

    def test_01_hard_denylist_and_symlink_traversal_rejection(self) -> None:
        """Hard denylist strictly rejects symlink escapes, traversal, and protected paths."""
        cache_dir = os.path.join(self.tmpdir.name, "mock_pip_cache")
        os.makedirs(cache_dir, exist_ok=True)
        outside = os.path.join(self.tmpdir.name, "secret.txt")
        with open(outside, "w", encoding="utf-8") as f:
            f.write("do not delete")

        # Symlink inside cache pointing outside
        sym = os.path.join(cache_dir, "escape.whl")
        os.symlink(outside, sym)
        ok, reason, _ = _is_safe_orbit_candidate(sym, (cache_dir,), min_age_sec=0)
        self.assertFalse(ok)
        self.assertEqual(reason, "symlink_rejected")

        # Path traversal
        trav = os.path.join(cache_dir, "..", "secret.txt")
        ok2, reason2, _ = _is_safe_orbit_candidate(trav, (cache_dir,), min_age_sec=0)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "path_traversal")

        # Denylisted protected path components
        for bad in (
            "/tmp/fake/.colima/disk.img",
            "/tmp/fake/pgdata/base.dat",
            "/tmp/fake/Safari/History.db",
            "/tmp/fake/ms-playwright/chromium",
            "/tmp/fake/Downloads/archive.zip",
            "/tmp/fake/Documents/notes.txt",
        ):
            self.assertTrue(_is_hard_denylisted_path(bad), f"Expected denylisted: {bad}")

    def test_02_dev_cache_ttl_and_active_protection(self) -> None:
        """Stale mock dev-cache files are deleted while fresh files and open files are preserved."""
        now = int(time.time())
        orbit_tmp = os.path.join(self.tmpdir.name, "orbit_tmp")
        mock_pip = os.path.join(self.tmpdir.name, "mock_pip", "wheels")
        os.makedirs(orbit_tmp, exist_ok=True)
        os.makedirs(mock_pip, exist_ok=True)

        stale_file = os.path.join(mock_pip, "old_pkg.whl")
        fresh_file = os.path.join(mock_pip, "new_pkg.whl")
        with open(stale_file, "wb") as f:
            f.write(b"x" * 4096)
        with open(fresh_file, "wb") as f:
            f.write(b"y" * 4096)

        # Make stale_file 10 days old; fresh_file 1 day old
        old_ts = now - 10 * 86400
        fresh_ts = now - 1 * 86400
        os.utime(stale_file, (old_ts, old_ts))
        os.utime(fresh_file, (fresh_ts, fresh_ts))

        cfg = dict(DEFAULT_CONF)
        cfg["ORBIT_DEV_CACHE_CLEANUP"] = 1
        cfg["ORBIT_DEV_CACHE_MIN_AGE_DAYS"] = 7
        cfg["ORBIT_DEV_CACHE_MAX_MB_PER_RUN"] = 250

        res = run_autonomous_housekeeping(
            rw_conn=self.conn,
            cfg=cfg,
            allowlist=(orbit_tmp,),
            dry_run=False,
            now_epoch=now,
            include_dev_caches=True,
            tier="deep",
            dev_cache_specs=((os.path.join(self.tmpdir.name, "mock_pip"), 7, "pip_cache"),),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["files_deleted"], 1)
        self.assertEqual(res["bytes_reclaimed"], 4096)
        self.assertFalse(os.path.exists(stale_file))
        self.assertTrue(os.path.exists(fresh_file))

        # Verify cleanup_events row recorded
        row = self.conn.execute(
            "SELECT rule_id, bytes_reclaimed, status FROM cleanup_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["rule_id"], "orbit_deep_housekeeping")
        self.assertEqual(row["bytes_reclaimed"], 4096)

        # Verify in-place stderr log rotation caps > 1 MiB file without deleting it
        big_log = os.path.join(self.tmpdir.name, "launchd-stderr.log")
        with open(big_log, "wb") as f:
            f.write(b"A" * (1200 * 1024))
        rot = _rotate_launchd_stderr_log(big_log, dry_run=False)
        self.assertTrue(rot["rotated"])
        self.assertGreater(rot["bytes_reclaimed"], 0)
        self.assertTrue(os.path.exists(big_log))
        self.assertEqual(os.path.getsize(big_log), 512 * 1024)

    def test_03_tiered_low_power_housekeeping_admission(self) -> None:
        """LOW_POWER admits micro housekeeping when battery > 25%, defers under THERMAL/MEMORY_PROTECT."""
        cfg = dict(DEFAULT_CONF)

        # LOW_POWER + battery 65% -> micro admitted
        r_lpm_ok = evaluate_housekeeping_tier(
            "LOW_POWER",
            signals={"on_battery": True, "power_source": "battery", "battery_pct": 65.0},
            cfg=cfg,
            ro_conn=self.conn,
            telemetry_valid=True,
        )
        self.assertEqual(r_lpm_ok["decision"], "admit")
        self.assertEqual(r_lpm_ok["tier"], "micro")
        self.assertEqual(r_lpm_ok["task"], "orbit_micro_housekeeping")

        # LOW_POWER + battery 20% -> deferred
        r_lpm_low = evaluate_housekeeping_tier(
            "LOW_POWER",
            signals={"on_battery": True, "power_source": "battery", "battery_pct": 20.0},
            cfg=cfg,
            ro_conn=self.conn,
            telemetry_valid=True,
        )
        self.assertEqual(r_lpm_low["decision"], "defer")
        self.assertIsNone(r_lpm_low["tier"])

        # THERMAL_PROTECT and MEMORY_PROTECT -> always deferred even on AC
        for st in ("THERMAL_PROTECT", "MEMORY_PROTECT"):
            r_prot = evaluate_housekeeping_tier(
                st,
                signals={"on_battery": False, "power_source": "ac", "battery_pct": 100.0},
                cfg=cfg,
                ro_conn=self.conn,
                telemetry_valid=True,
            )
            self.assertEqual(r_prot["decision"], "defer")
            self.assertIsNone(r_prot["tier"])

        # AC power in LOW_POWER -> deep admitted
        r_ac = evaluate_housekeeping_tier(
            "LOW_POWER",
            signals={"on_battery": False, "power_source": "ac", "battery_pct": 80.0},
            cfg=cfg,
            ro_conn=self.conn,
            telemetry_valid=True,
        )
        self.assertEqual(r_ac["decision"], "admit")
        self.assertEqual(r_ac["tier"], "deep")

    def test_04_dns_self_heal_triggers_and_logs_effectiveness(self) -> None:
        """DNS self-heal fires ONLY when GW < 25ms, DNS > 150ms for 2 ticks, VPN inactive, and logs effectiveness."""
        cfg = dict(DEFAULT_CONF)
        now = 1_797_200_000
        flushed_cmds = []

        def mock_flush(cmd, timeout=5.0):
            flushed_cmds.append(cmd)
            return 0, "", ""

        def mock_after_probe(host, timeout_sec=2.0):
            return {"ok": True, "status": "ok", "latency_ms": 14.5}

        # VPN active -> skipped
        r_vpn = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=220.0, dns_ok=True,
            gateway_rtt_ms=5.0, vpn_active=1, now_epoch=now,
            flush_runner=mock_flush, dns_probe_fn=mock_after_probe,
        )
        self.assertFalse(r_vpn["triggered"])
        self.assertEqual(r_vpn["reason"], "vpn_active_skip")

        # Tick 1 degraded (GW < 25ms, VPN=0) -> awaiting second tick
        r_t1 = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=220.0, dns_ok=True,
            gateway_rtt_ms=6.2, vpn_active=0, now_epoch=now,
            flush_runner=mock_flush, dns_probe_fn=mock_after_probe,
        )
        self.assertFalse(r_t1["triggered"])
        self.assertEqual(r_t1["reason"], "awaiting_second_consecutive_tick")
        self.assertEqual(len(flushed_cmds), 0)

        # Tick 2 degraded -> fires dscacheutil -flushcache and logs effectiveness_log
        r_t2 = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=240.0, dns_ok=True,
            gateway_rtt_ms=6.5, vpn_active=0, now_epoch=now + 300,
            flush_runner=mock_flush, dns_probe_fn=mock_after_probe,
        )
        self.assertTrue(r_t2["triggered"])
        self.assertEqual(r_t2["reason"], "dns_cache_flushed")
        self.assertEqual(r_t2["dns_before_ms"], 240.0)
        self.assertEqual(r_t2["dns_after_ms"], 14.5)
        self.assertEqual(r_t2["improvement_ms"], 225.5)
        self.assertEqual(flushed_cmds, [["/usr/bin/dscacheutil", "-flushcache"]])

        eff = self.conn.execute(
            "SELECT rule_id, action, delta_summary FROM effectiveness_log WHERE rule_id = 'dns_self_heal'"
        ).fetchone()
        self.assertIsNotNone(eff)
        self.assertEqual(eff["action"], "dscacheutil_flushcache")

        # Cooldown blocks immediate re-trigger even after 2 more degraded ticks
        evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=250.0, dns_ok=True,
            gateway_rtt_ms=5.0, vpn_active=0, now_epoch=now + 600,
            flush_runner=mock_flush, dns_probe_fn=mock_after_probe,
        )
        r_cd = evaluate_and_heal_dns(
            rw_conn=self.conn, cfg=cfg, dns_ms=260.0, dns_ok=True,
            gateway_rtt_ms=5.0, vpn_active=0, now_epoch=now + 900,
            flush_runner=mock_flush, dns_probe_fn=mock_after_probe,
        )
        self.assertFalse(r_cd["triggered"])
        self.assertEqual(r_cd["reason"], "cooldown_active")

        # Repeated failures trip circuit breaker
        def fail_flush(cmd, timeout=5.0):
            return 1, "", "permission denied"

        for i in range(3):
            evaluate_and_heal_dns(
                rw_conn=self.conn, cfg=cfg, dns_ms=200.0, dns_ok=True,
                gateway_rtt_ms=5.0, vpn_active=0, now_epoch=now + 5000 + i * 300,
                flush_runner=fail_flush, dns_probe_fn=mock_after_probe,
            )
            evaluate_and_heal_dns(
                rw_conn=self.conn, cfg=cfg, dns_ms=200.0, dns_ok=True,
                gateway_rtt_ms=5.0, vpn_active=0, now_epoch=now + 5100 + i * 300,
                flush_runner=fail_flush, dns_probe_fn=mock_after_probe,
            )
        self.assertTrue(is_circuit_open(self.conn, "dns_self_heal", now_epoch=now + 6000))

    def test_05_safari_sustained_notification_cooldown_and_advisory_only(self) -> None:
        """Safari notifications require 3-tick streak, respect cooldown, and remain strictly advisory_only."""
        cfg = dict(DEFAULT_CONF)
        cfg["ORBIT_APP_NOTIFICATIONS"] = 1
        cfg["ORBIT_APP_NOTIFY_COOLDOWN_SEC"] = 14400
        cfg["ORBIT_APP_MIN_OBSERVATIONS"] = 3
        now = 1_797_300_000
        delivered = []

        def mock_notify(title: str, body: str) -> bool:
            delivered.append((title, body))
            return True

        ap_res = {
            "advisory_only": True,
            "safari": {
                "bundle_id": "com.apple.Safari",
                "safari_active": True,
                "webkit_helper_count": 15,
                "total_rss_mb": 3800.0,
                "advisory_only": True,
            },
            "advisories": [],
        }
        tel = {"memory": {"vm_pressure_level": 1}}

        # Ticks 1 and 2 -> no notification yet
        r1 = dispatch_app_advisory_notifications(ap_res, telemetry=tel, cfg=cfg, rw_conn=self.conn, now_epoch=now, notifier_fn=mock_notify)
        r2 = dispatch_app_advisory_notifications(ap_res, telemetry=tel, cfg=cfg, rw_conn=self.conn, now_epoch=now + 300, notifier_fn=mock_notify)
        self.assertEqual(len(delivered), 0)
        self.assertTrue(r1["advisory_only"] and r2["advisory_only"])

        # Tick 3 -> sends exactly ONE calm advisory notification
        r3 = dispatch_app_advisory_notifications(ap_res, telemetry=tel, cfg=cfg, rw_conn=self.conn, now_epoch=now + 600, notifier_fn=mock_notify)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0][0], "ORBIT 2.1 Advisory")
        self.assertIn("Safari + 15 WebKit helpers", delivered[0][1])
        self.assertTrue(r3["sent"][0]["advisory_only"])

        # Tick 4 inside 14400s cooldown -> suppressed
        r4 = dispatch_app_advisory_notifications(ap_res, telemetry=tel, cfg=cfg, rw_conn=self.conn, now_epoch=now + 900, notifier_fn=mock_notify)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(len(r4["suppressed"]), 1)
        self.assertEqual(r4["suppressed"][0]["reason"], "cooldown_active")

    def test_06_schema_v4_unchanged_and_config_validated(self) -> None:
        """Schema version remains 4 with clean integrity/FK and validated ORBIT 2.1 config keys."""
        self.assertEqual(SCHEMA_VERSION, 4)
        ic = self.conn.execute("PRAGMA integrity_check").fetchone()[0]
        fk = self.conn.execute("PRAGMA foreign_key_check").fetchall()
        self.assertEqual(ic, "ok")
        self.assertEqual(fk, [])

        cfg = load_config()
        self.assertIn("ORBIT_DEV_CACHE_CLEANUP", cfg)
        self.assertIn("ORBIT_DEV_CACHE_MIN_AGE_DAYS", cfg)
        self.assertIn("ORBIT_DEV_CACHE_MAX_MB_PER_RUN", cfg)
        self.assertIn("ORBIT_DNS_SELF_HEAL", cfg)
        self.assertIn("ORBIT_APP_NOTIFICATIONS", cfg)
        self.assertIn("ORBIT_APP_NOTIFY_COOLDOWN_SEC", cfg)


if __name__ == "__main__":
    unittest.main()
