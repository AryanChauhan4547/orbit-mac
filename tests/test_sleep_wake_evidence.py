"""Existing Sleep/Wake output, with only generated pmset text and no OS probes."""
import contextlib
import io
import json
from pathlib import Path
import re
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, core, dashboard, hardware_env as hw, predict


def event(at, kind, source=None, charge=None, day="2026-12-18", zone="+0000"):
    text = f"{day} {at} {zone} {kind} generated fixture"
    if source is not None:
        text += " Using " + source
    if charge is not None:
        text += f" (Charge:{charge}%)"
    return text


def sleep(at="00:00:00", source="BATT", charge=80, **kwargs):
    return event(at, "Sleep", source, charge, **kwargs)


def wake(at="00:10:00", source="BATT", charge=76, **kwargs):
    return event(at, "Wake", source, charge, **kwargs)


def dark(at="00:05:00", source="BATT", charge=None, **kwargs):
    return event(at, "DarkWake", source, charge, **kwargs)


class SleepWakeEvidence(unittest.TestCase):
    def parse(self, lines, rc=0, diagnostics=""):
        with mock.patch.object(hw, "run_cmd", return_value=(rc, "\n".join(lines), diagnostics)) as reader:
            raw, src = hw._parse_pmset_log(refresh=True)
            self.assertEqual(reader.call_args_list, [mock.call(["pmset", "-g", "log"], timeout=5.0)])
        return raw, src, hw.sleep_wake_evidence(raw)

    def test_ac_wake_frequency_does_not_supply_battery_impact(self):
        log = [sleep(source="AC", charge=None)] + [
            dark(at=f"00:{i:02}:00", source="AC") for i in range(1, 16)
        ] + [wake(at="00:20:00", source="AC", charge=None)]
        raw, _, view = self.parse(log)
        self.assertEqual(view["logged_counts"], {"sleeps": 1, "user_wakes": 1, "dark_wakes": 15})
        self.assertEqual(view["battery_endpoint_windows"], [])
        self.assertEqual(raw["sleep_battery_drain_events"], [])
        self.assertEqual(raw["dark_wake_battery_impact"], "unavailable")
        self.assertEqual(view["attributable_battery_impact"], "unavailable")

    def test_unavailable_unparseable_or_diagnostic_log_never_implies_zero_frequency(self):
        for expected_src, lines, rc, diagnostics in (
            ("live", ["unparseable but nonempty output"], 0, ""),
            ("unavailable", [], 0, ""),
            ("unavailable", [sleep(), wake()], 1, "denied"),
            ("live", [sleep(), wake()], 0, "known partial return"),
        ):
            with self.subTest(lines=lines, rc=rc, diagnostics=diagnostics):
                raw, source, view = self.parse(lines, rc, diagnostics)
                self.assertEqual(source, expected_src)
                self.assertIsNone(view["logged_counts"])
                self.assertIsNone(raw["dark_wakes"])
                self.assertFalse(view["battery_endpoint_windows"])
                self.assertEqual(view["attributable_battery_impact"], "unavailable")

    def test_complete_batt_endpoints_are_points_not_energy_or_attribution(self):
        raw, _, view = self.parse([sleep(), dark(), wake(charge=76)])
        window, = view["battery_endpoint_windows"]
        self.assertEqual(window["power_source_scope"], "logged_batt_transitions")
        self.assertEqual((window["start_pct"], window["end_pct"], window["change_pct_points"]), (80, 76, -4))
        self.assertEqual(window["dark_wakes_during_sleep"], 1)
        self.assertEqual(raw["sleep_battery_drain_events"][0]["drop_pct"], 4)
        for no_claim in ("energy_used", "watts", "continuous_power_source"):
            self.assertNotIn(no_claim, window)
        self.assertEqual(view["attributable_battery_impact"], "unavailable")
        # Correct chronology across a timestamp offset change, not lexical time.
        _, _, changed_offset = self.parse([sleep(at="01:00:00", zone="+0100"),
                                           wake(at="00:10:00", zone="+0000")])
        self.assertEqual(changed_offset["battery_endpoint_windows"][0]["change_pct_points"], -4)

    def test_missing_mixed_unpaired_unparseable_and_bad_chronology_cannot_pair(self):
        for lines in (
            [sleep(), wake(source="AC")],
            [sleep(source="AC"), wake()],
            [sleep(), dark(source="AC"), wake()],
            [sleep(), dark(source=None), wake()],
            [sleep(), dark(charge=101), wake()],
            [sleep(), wake(charge=None)],
            [sleep(), wake(charge=180)],
            [sleep(), wake(at="00:00:00")],
            [sleep(charge=None), wake()],
            [sleep(charge=101), wake()],
            [sleep(), wake(source=None)],
            [sleep(), "2026-12-18 00:02:00 +0000 Notification generated fixture Using AC", wake()],
            [sleep(), "2026-12-18 00:02:00 +0000 Power Source changed to AC", wake()],
            [sleep(), "2026-12-18 bad-clock +0000 DarkWake partial fixture", wake()],
            [sleep(), dark(day="2026-13-18"), wake()],
            [sleep(at="01:00:00"), wake(at="00:50:00")],
            [sleep(), dark(at="00:09:00"), wake(at="00:08:00")],
            [sleep()],
            [wake()],
        ):
            with self.subTest(lines=lines):
                raw, _, view = self.parse(lines)
                self.assertFalse(view["battery_endpoint_windows"])
                self.assertFalse(raw["sleep_battery_drain_events"])
                self.assertEqual(view["attributable_battery_impact"], "unavailable")
        # An earlier mixed span does not erase a subsequent complete pair.
        _, _, view = self.parse([sleep(), dark(source="AC"), wake(),
                                  sleep(at="01:00:00"), wake(at="01:10:00", charge=79)])
        self.assertEqual([w["change_pct_points"] for w in view["battery_endpoint_windows"]], [-1])

    def test_unchanged_and_upward_endpoints_are_not_filtered_out_of_sample(self):
        all_lines = []
        for i, (delta, dark_count) in enumerate(((-3, 0), (0, 1), (2, 2))):
            all_lines += [sleep(at=f"0{i}:00:00")]
            all_lines += [dark(at=f"0{i}:0{n}:00") for n in range(1, dark_count + 1)]
            all_lines += [wake(at=f"0{i}:10:00", charge=80 + delta)]
        raw, _, view = self.parse(all_lines)
        self.assertEqual([w["change_pct_points"] for w in view["battery_endpoint_windows"]], [-3, 0, 2])
        for extra in ({}, {"stats": {"dark_wake_count": 777}}):
            result = predict.compute_cross_resource_correlations(None,
                    snapshot={"sleep_wake": {"log_analysis": raw, **extra}}, telemetry_rows=[])
            pair = next(p for p in result["pairs"] if p["id"] == "darkwake_vs_battery_drain")
            self.assertEqual(pair["sample_count"], 3)
            self.assertEqual(pair["dark_wakes_total"], 3)
            self.assertLess(pair["pearson_r"]["dark_wakes_vs_drop_pct"], -0.9)
            self.assertEqual(pair["dark_wake_battery_impact"], "unavailable")
            self.assertTrue(pair["correlation_is_not_causation"])

    def test_real_logged_zero_is_not_replaced_by_unrelated_pmset_stats(self):
        raw, _, _ = self.parse([sleep(), wake(charge=80)])
        snapshot = {"sleep_wake": {"log_analysis": raw, "stats": {"dark_wake_count": 77}}}
        report = predict.compute_cross_resource_correlations(None, snapshot=snapshot, telemetry_rows=[])
        pair = next(p for p in report["pairs"] if p["id"] == "darkwake_vs_battery_drain")
        self.assertEqual(pair["dark_wakes_total"], 0)
        self.assertIn("0 DarkWake event(s) in parsed log", pair["finding"])
        self.assertNotIn("77 DarkWake", pair["finding"])

    def test_legacy_cached_count_preserved_without_requerying_or_accepting_old_impact(self):
        old = {"events": [], "sleep_battery_drain_events": [{"drop_pct": 7}],
               "dark_wake_battery_impact": "high", "total_events_parsed": 17,
               "sleeps": 1, "user_wakes": 1, "dark_wakes": 15}
        conn = self.cache_db()
        core.set_cached(conn, "sleep_wake_log_v3", 1800, old, now=1_800_000_000)
        before = conn.total_changes
        with (mock.patch.object(hw.time, "time", return_value=1_800_000_001),
              mock.patch.object(hw, "run_cmd", side_effect=AssertionError("would re-query old cache"))):
            data, source = hw._parse_pmset_log(ro_conn=conn, refresh=False)
        self.assertEqual(conn.total_changes, before)
        self.assertEqual(source, "kv_cache")
        self.assertEqual(data["dark_wakes"], 15)
        self.assertFalse(data["sleep_battery_drain_events"])
        self.assertEqual(data["dark_wake_battery_impact"], "unavailable")
        self.assertEqual(hw.sleep_wake_evidence(data)["log_count_source"], "legacy_log_counts_only")
        self.assertIsNone(hw.sleep_wake_evidence(dict(old, total_events_parsed=0))["logged_counts"])

    def cache_db(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE kv_cache(key TEXT PRIMARY KEY, updated_ts INTEGER, ttl_sec INTEGER, payload_json TEXT)")
        return db

    def test_future_cache_is_unavailable_without_requery_and_normal_expiry_is_preserved(self):
        raw, _, _ = self.parse([sleep(), wake()])
        db, ts = self.cache_db(), 1_800_000_000
        core.set_cached(db, "sleep_wake_log_v3", 1800, raw, now=ts)
        with mock.patch.object(hw, "run_cmd", return_value=(1, "", "fixture denied")) as probe:
            with mock.patch.object(hw.time, "time", return_value=ts - 120):
                data, _ = hw._parse_pmset_log(ro_conn=db)
                self.assertIsNone(hw.sleep_wake_evidence(data)["logged_counts"])
                self.assertFalse(hw.sleep_wake_evidence(data)["battery_endpoint_windows"])
            with mock.patch.object(hw.time, "time", return_value=ts + 1800):
                data, _ = hw._parse_pmset_log(ro_conn=db)
                self.assertEqual(hw.sleep_wake_evidence(data)["battery_endpoint_windows"][0]["change_pct_points"], -4)
            probe.assert_not_called()
            with mock.patch.object(hw.time, "time", return_value=ts + 1801):
                data, _ = hw._parse_pmset_log(ro_conn=db)
                self.assertIsNone(hw.sleep_wake_evidence(data)["logged_counts"])
            self.assertEqual(probe.call_args_list, [mock.call(["pmset", "-g", "log"], timeout=5.0)])

    def test_only_ten_recent_ordered_endpoint_pairs_can_be_retained(self):
        lines = [text for minute in range(12) for text in
            (sleep(at=f"00:{2 * minute:02}:00"), wake(at=f"00:{2 * minute + 1:02}:00", charge=79))]
        raw, _, view = self.parse(lines)
        self.assertEqual(view["logged_counts"]["sleeps"], 12)
        windows = view["battery_endpoint_windows"]
        self.assertEqual(len(windows), 10)
        self.assertIn("00:04:00", windows[0]["sleep_at"])
        self.assertIn("00:23:00", windows[-1]["wake_at"])
        duplicate_window = dict(raw, battery_endpoint_windows=[windows[0], windows[0]])
        self.assertFalse(hw.sleep_wake_evidence(duplicate_window)["battery_endpoint_windows"])
        invalid = dict(windows[-1], change_pct_points=-99)
        mutated = dict(raw, battery_endpoint_windows=[*windows[:-1], invalid])
        self.assertFalse(hw.sleep_wake_evidence(mutated)["battery_endpoint_windows"])

    def test_separate_stats_distinguish_real_zero_from_missing_or_malformed(self):
        with mock.patch.object(hw, "run_cmd", return_value=(0, "Sleep Count:0\nDark Wake Count:unsupported\nUser Wake Count:2", "")):
            self.assertEqual(hw._parse_pmset_stats(), {"sleep_count": 0, "dark_wake_count": None, "user_wake_count": 2})
        for output, want in (("Dark Wake Count: 0\nHistorical Dark Wake Count: 500", 0),
                             ("Dark Wake Count: 0\nDark Wake Count: 500", None),
                             ("Dark Wake Count: 0\nDark Wake Count: 0", None)):
            with self.subTest(output=output), mock.patch.object(hw, "run_cmd", return_value=(0, output, "")):
                self.assertEqual(hw._parse_pmset_stats()["dark_wake_count"], want)
        with mock.patch.object(hw, "run_cmd", return_value=(1, "", "denied")):
            self.assertEqual(hw._parse_pmset_stats(), {"sleep_count": None, "dark_wake_count": None, "user_wake_count": None})

    def test_cli_and_generated_status_use_same_scoped_view_and_ignore_raw_impact(self):
        raw, _, view = self.parse([sleep(), wake(charge=79)])
        raw["dark_wake_battery_impact"] = "high"
        fixture = {"sleep_wake": {"log_analysis": raw}}
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            cli._print_section_text("sleep_wake", fixture, {})
        text = buf.getvalue()
        self.assertIn("Logged Sleep / DarkWake / Wake: 1 / 0 / 1", text)
        self.assertIn("latest charge change -1 percentage points", text)
        self.assertIn("DarkWake-attributed battery impact: unavailable", text)
        self.assertNotIn("high", text)
        page = dashboard.generate_dashboard_html(fixture)
        data = json.loads(re.search(r'<script id="sysopt-data" type="application/json">(.*?)</script>', page, re.S)[1])
        self.assertEqual(data["sleep_wake_evidence"], view)


if __name__ == "__main__":
    unittest.main()
