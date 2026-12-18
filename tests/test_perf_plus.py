"""Tests for sys_optimizer.perf_plus (stdlib unittest, Linux-safe)."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "src"))
try:
    from sys_optimizer import perf_plus as pp
except ImportError:  # VM layout: perf_plus.py sits beside this test
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import perf_plus as pp

PROCS = {"top_coalitions": [
    {"name": "Safari.app", "phys_footprint_mb": 1234.4, "cpu_pct": 12.3,
     "procs": 9, "category": "browser"},
    {"name": "Cursor", "phys_footprint_mb": 800.0, "cpu_pct": 40.0,
     "procs": 5, "category": "dev"},
]}


class CulpritTests(unittest.TestCase):
    def test_thresholds(self):
        self.assertTrue(pp.should_name_culprit(2, 80, 0))
        self.assertTrue(pp.should_name_culprit(1, 29, 0))
        self.assertTrue(pp.should_name_culprit(1, 80, 100 * 1024 * 1024))
        self.assertFalse(pp.should_name_culprit(1, 44, 0))
        self.assertFalse(pp.should_name_culprit(None, None, None))

    def test_format(self):
        self.assertEqual(pp.format_culprit(PROCS),
                         "culprit=Safari:1234MB,cpu=12%")
        self.assertIsNone(pp.format_culprit({"top_coalitions": []}))
        self.assertIsNone(pp.format_culprit(None))

    def test_suffix_and_swap_parse(self):
        self.assertEqual(pp.parse_swap_bytes("x | swap=1424.75M | y"),
                         int(1424.75 * 1024 ** 2))
        self.assertEqual(pp.culprit_log_suffix(PROCS, 1, 44), "")
        self.assertIn("culprit=Safari",
                      pp.culprit_log_suffix(PROCS, 2, 44))
        grown = pp.culprit_log_suffix(
            PROCS, 1, 44, swap_used_bytes=int(1600 * 1024 ** 2),
            prev_log_line="swap=1400.0M")
        self.assertIn("culprit=Safari", grown)


class DevCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.home = os.path.join(self.tmp, "home")
        self.cache = os.path.join(self.home, "Library", "Caches", "Homebrew")
        self.proj = os.path.join(self.home, "Documents", "oldproj")
        os.makedirs(os.path.join(self.cache, "oldpkg"))
        os.makedirs(os.path.join(self.proj, "node_modules", "dep"))
        os.makedirs(os.path.join(self.proj, ".git"))
        for p in (os.path.join(self.cache, "oldpkg", "f.bin"),
                  os.path.join(self.proj, "node_modules", "dep", "i.js")):
            with open(p, "wb") as fh:
                fh.write(b"x" * 4096)
        self.now = time.time()
        old = self.now - 40 * 86400
        for p in (os.path.join(self.cache, "oldpkg"),
                  os.path.join(self.proj, "node_modules")):
            os.utime(p, (old, old))

    def scan(self, dirty=False):
        return pp.scan_dev_caches(
            now=self.now, home=self.home,
            cache_roots=[("homebrew_cache", self.cache)],
            project_roots=[os.path.join(self.home, "Documents")],
            size_fn=lambda p: 5000,
            git_dirty_fn=lambda repo: dirty)

    def test_dry_run_manifest_never_deletes(self):
        m = self.scan()
        self.assertTrue(m["dry_run"])
        self.assertEqual(m["item_count"], 2)
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "oldpkg")))
        self.assertTrue(os.path.isdir(os.path.join(self.proj, "node_modules")))

    def test_git_dirty_gate(self):
        m = self.scan(dirty=True)
        paths = [i["path"] for i in m["items"]]
        self.assertFalse(any("node_modules" in p for p in paths))
        self.assertTrue(any(s["why"] == "git_dirty_or_unknown"
                            for s in m["skipped"]))

    def test_age_gate_and_allowlist(self):
        os.utime(os.path.join(self.cache, "oldpkg"), (self.now, self.now))
        m = self.scan()
        self.assertFalse(any("oldpkg" in i["path"] for i in m["items"]))
        self.assertFalse(pp.is_allowlisted("/etc/passwd", [self.cache]))
        self.assertTrue(pp.is_allowlisted(
            os.path.join(self.cache, "oldpkg"), [self.cache]))

    def test_apply_requires_confirm_and_trashes_with_undo(self):
        m = self.scan()
        refused = pp.apply_dev_cache_manifest(m, confirm=False)
        self.assertFalse(refused["applied"])
        self.assertTrue(os.path.isdir(os.path.join(self.cache, "oldpkg")))
        trash = os.path.join(self.tmp, "Trash")
        undo = os.path.join(self.tmp, "undo")
        res = pp.apply_dev_cache_manifest(m, confirm=True, trash_dir=trash,
                                          undo_dir=undo, now=self.now)
        self.assertTrue(res["applied"])
        self.assertEqual(len(res["moved"]), 2)
        self.assertFalse(os.path.exists(os.path.join(self.cache, "oldpkg")))
        with open(res["undo_manifest"]) as fh:
            self.assertEqual(len(json.load(fh)["moved"]), 2)


class WatchdogTests(unittest.TestCase):
    def test_episode_logic(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "x.log")
            stamp = os.path.join(tmp, "stamp.json")
            notes = []
            notify = lambda t, b: notes.append((t, b))
            with open(log, "w") as fh:
                fh.write("hi\n")
            now = time.time()
            os.utime(log, (now - 2000, now - 2000))
            r1 = pp.watchdog_check(log, stamp, now=now, notify_fn=notify)
            self.assertEqual(r1["action"], "alert")
            r2 = pp.watchdog_check(log, stamp, now=now + 60, notify_fn=notify)
            self.assertEqual(r2["action"], "none")  # once per episode
            os.utime(log, (now + 120, now + 120))
            r3 = pp.watchdog_check(log, stamp, now=now + 120,
                                   notify_fn=notify)
            self.assertEqual(r3["action"], "recovered")
            self.assertEqual(len(notes), 2)

    def test_dry_run_no_stamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            stamp = os.path.join(tmp, "s.json")
            r = pp.watchdog_check(os.path.join(tmp, "missing.log"), stamp,
                                  now=time.time(), dry_run=True)
            self.assertEqual(r["action"], "alert")
            self.assertFalse(os.path.exists(stamp))

    def test_rotate(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "x.log")
            with open(log, "wb") as fh:
                fh.write(b"y" * 2048)
            self.assertFalse(pp.rotate_log(log, max_bytes=4096)["rotated"])
            self.assertTrue(pp.rotate_log(log, max_bytes=1024)["rotated"])
            self.assertTrue(os.path.exists(log + ".1.gz"))
            self.assertEqual(os.path.getsize(log), 0)

    def test_plist(self):
        plist = pp.watchdog_plist()
        self.assertIn("--watchdog", plist)
        self.assertIn("StartInterval", plist)


class PerfAuditTests(unittest.TestCase):
    def test_dns_threshold(self):
        self.assertFalse(pp.dns_recommendation(
            50, {"1.1.1.1": 45})["recommend_switch"])  # 10% only
        rec = pp.dns_recommendation(50, {"1.1.1.1": 30, "8.8.8.8": 40})
        self.assertTrue(rec["recommend_switch"])
        self.assertEqual(rec["best_candidate"], "1.1.1.1")
        self.assertFalse(rec["auto_switch"])

    def test_pmset_and_floor_and_login(self):
        settings = pp.parse_pmset(" lowpowermode 0\n powernap 1\n womp 1\n")
        findings = pp.audit_pmset(settings, profile="eco")
        self.assertEqual({f["setting"] for f in findings},
                         {"lowpowermode", "powernap", "womp"})
        self.assertTrue(pp.free_space_finding(10, 100)["below_floor"])
        self.assertFalse(pp.free_space_finding(50, 100)["below_floor"])
        items = pp.audit_login_items([
            {"name": "com.apple.Safari", "path": "/x"},
            {"name": "com.example.heavy", "path": "/y"}])
        self.assertEqual(len(items), 1)

    def test_collect_audit_report_only(self):
        def runner(argv):
            if argv[:2] == ["scutil", "--dns"]:
                return 0, "nameserver[0] : 192.168.1.1\n"
            if argv[:2] == ["pmset", "-g"]:
                return 0, " lowpowermode 0\n womp 0\n"
            return 0, ""
        audit = pp.collect_perf_audit(
            profile="balanced", runner=runner, home="/nonexistent-home",
            dns_measure_fn=lambda ip: 20.0 if ip == "1.1.1.1" else 50.0,
            disk_usage_fn=lambda p: type("U", (), {
                "free": 50, "total": 100, "used": 50})())
        self.assertTrue(audit["report_only"])
        dns = [f for f in audit["findings"] if f["area"] == "dns"][0]
        self.assertTrue(dns["recommend_switch"])


if __name__ == "__main__":
    unittest.main()


class AutoCleanTests(unittest.TestCase):
    def test_tier_classification(self):
        self.assertEqual(pp.classify_tier(
            "/Users/x/Library/Caches/Homebrew/old", "homebrew_cache", 40), "A")
        self.assertEqual(pp.classify_tier(
            "/Users/x/Documents/proj/node_modules", "node_modules", 40), "A")
        self.assertEqual(pp.classify_tier(
            "/Users/x/Documents/thesis.docx", "duplicate_files", 90), "C")
        self.assertEqual(pp.classify_tier(
            "/x/docker", "docker_images", 90), "B")
        self.assertEqual(pp.classify_tier(
            "/x/snap", "apfs_snapshots", 90), "B")
        self.assertEqual(pp.classify_tier(
            "/x/cache", "yarn_cache", 5), "C")  # too recent
        self.assertEqual(pp.classify_tier(
            "/x/node_modules", "node_modules", 90, git_dirty=True), "C")

    def test_due_cadence_and_pressure(self):
        now = 1_000_000_000.0
        state = {"last_auto_clean_epoch": now - 3600,
                 "last_weekly_epoch": now - 3600}
        self.assertFalse(pp.auto_clean_due(state, now)["due"])
        state["last_auto_clean_epoch"] = now - 7 * 3600
        due = pp.auto_clean_due(state, now, disk_free_pct=10)
        self.assertTrue(due["due"])
        self.assertTrue(due["disk_pressure_report"])
        self.assertEqual(due["budget_bytes"], pp.AUTO_CLEAN_BUDGET_BYTES)

    def test_cycle_budget_report_and_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state.json")
            manifest = {"items": [
                {"path": "/c/old", "category": "yarn_cache",
                 "size_bytes": 300 * 1024 ** 2, "age_days": 60},
                {"path": "/d/img", "category": "docker_images",
                 "size_bytes": 900 * 1024 ** 2, "age_days": 60}]}
            applied = []
            def fake_apply(m, confirm=False, now=None):
                applied.append(m)
                return {"freed_bytes": m["total_bytes"], "moved": []}
            now = time.time()
            rep = pp.auto_clean_cycle(
                now=now, cfg={"PERF_PLUS_AUTO_CLEAN": "report"},
                state_path=state, scan_fn=lambda **kw: manifest,
                apply_fn=fake_apply)
            self.assertTrue(rep["report_only"])
            self.assertEqual(applied, [])  # report mode never applies
            self.assertEqual(rep["manifest"]["item_count"], 1)  # Tier B out
            # reset cadence, then enabled apply
            with open(state, "w") as fh:
                json.dump({"last_auto_clean_epoch": 0,
                           "last_weekly_epoch": now}, fh)
            res = pp.auto_clean_cycle(
                now=now, cfg={}, state_path=state,
                scan_fn=lambda **kw: manifest, apply_fn=fake_apply)
            self.assertEqual(len(applied), 1)
            self.assertIn("auto_clean:300MB", res["actions"])
            # disabled config
            off = pp.auto_clean_cycle(
                now=now, cfg={"PERF_PLUS_AUTO_CLEAN": "0"},
                state_path=state, scan_fn=lambda **kw: manifest)
            self.assertFalse(off["ran"])


class AutonomyTests(unittest.TestCase):
    def test_governor_hysteresis_and_cooldown(self):
        now = 1_000_000.0
        d1 = pp.governor_auto_decision("balanced", "performance", {}, now)
        self.assertFalse(d1["switch"])
        d2 = pp.governor_auto_decision("balanced", "performance",
                                       d1["state"], now + 300)
        self.assertTrue(d2["switch"])
        d3 = pp.governor_auto_decision("performance", "balanced",
                                       d2["state"], now + 600)
        self.assertFalse(d3["switch"])  # cooldown, no flap
        eco = pp.governor_auto_decision("performance", "eco",
                                        d2["state"], now + 600)
        self.assertTrue(eco["switch"])  # safety switches immediately

    def test_manual_profile_respected(self):
        now = 1_000_000.0
        d = pp.governor_auto_decision("balanced", "performance", {}, now,
                                      mode="manual",
                                      active_updated_epoch=now - 3600)
        self.assertFalse(d["switch"])

    def test_weekly_summary(self):
        lines = [
            "2026-12-18 10:00:00 | free=44% | batt=80%(AC) | actions=noop",
            "2026-12-18 11:00:00 | free=25% | batt=70%(batt) | "
            "actions=auto_clean:512MB | culprit=Safari:1234MB,cpu=12%",
            "2026-12-18 12:00:00 | free=40% | batt=65%(batt) | "
            "actions=auto_clean:1.0GB | culprit=Safari:1100MB,cpu=9%",
        ]
        s = pp.build_weekly_summary(lines, pending_approvals=2)
        self.assertEqual(s["space_freed_mb"], 1536.0)
        self.assertEqual(s["top_culprits"][0]["name"], "Safari")
        self.assertEqual(s["free_ram_pct"]["min"], 25)
        with tempfile.TemporaryDirectory() as tmp:
            notes = []
            r = pp.weekly_summary_cycle(
                time.time(), lines,
                state_path=os.path.join(tmp, "st.json"),
                summary_dir=tmp, notify_fn=lambda t, b: notes.append(b),
                pending_approvals=2)
            self.assertTrue(r["ran"])
            self.assertTrue(os.path.exists(r["path"]))
            self.assertEqual(len(notes), 1)
            r2 = pp.weekly_summary_cycle(
                time.time(), lines,
                state_path=os.path.join(tmp, "st.json"), summary_dir=tmp)
            self.assertFalse(r2["ran"])
