"""Generated process lines and read-only CPU views; all native calls mocked."""
import contextlib
import io
import json
import math
from pathlib import Path
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, dashboard, predict, resources

UID = 42013
SELF = 712761
APP = 712762


def row(pid, cpu=".2", elapsed="00:05:00", command="/fixture/OrbitReview.app/Contents/MacOS/lab", uid=UID):
    return f"{pid} 1 {uid} {cpu} 0.5 2048 {elapsed} S {command}"


ROOT = row(1, cpu="0", command="/fixture/monitor-root", uid=0)
AGENT = row(SELF, cpu="0", command="/fixture/runner")
APP_LOW = row(APP)


def generated_census(lines=(ROOT, AGENT, APP_LOW), rc=0, stderr=""):
    def mock_run(argv, **kw):
        if argv == ["lsappinfo", "list"]:
            return 0, "", ""
        if argv[:2] == ["ps", "-axo"]:
            return rc, "\n".join(lines), stderr
        raise AssertionError("Unexpected command in the generated fixture")
    with (mock.patch.object(resources, "run_cmd", side_effect=mock_run) as observed,
          mock.patch.object(resources.os, "getuid", return_value=UID),
          mock.patch.object(resources.os, "getpid", return_value=SELF),
          mock.patch.object(resources.os, "getppid", return_value=SELF-1),
          mock.patch.object(resources, "get_proc_rusage", return_value=None),
          mock.patch.object(resources.os, "kill", side_effect=AssertionError("No CPU actions"))):
        sample = resources.collect_processes()
        assert [m.args[0][0] for m in observed.call_args_list] == ["lsappinfo", "ps"]
    return sample


def fixture_snap(processes=None):
    snap = {
        "health_score": {"total": 80, "grade": "B", "categories": {}},
        "telemetry": {
            "memory": {"free_pct": 60, "vm_pressure_level": 1, "vm_pressure_label": "normal",
                       "vm_stat": {"bytes": {}}},
            "disk": {"critical": False}, "power": {}, "sysload": {},
            "cpu": {"load_1m": 1.0, "load_5m": 1.1, "load_15m": 1.2, "p_cores": 2, "e_cores": 2}},
        "cpu_usage": {"source": "generated_fixture",
                      "cores": [{"core": 0, "busy_pct": 0},
                                {"core": 1, "busy_pct": None},
                                {"core": 2},
                                {"core": 3, "busy_pct": 5.5}]},
        "storage": {}, "services": {"launch_agent": {"loaded": True}},
        "security": {"baseline_initialized": True}, "predictions": {"status": "ok"},
    }
    if processes is not None:
        snap["processes"] = processes
    return snap


def cli_text(mode, snap):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        cli._print_section_text(mode, snap, {})
    return buf.getvalue()


def embedded(snap):
    return json.loads(re.search(r'<script id="sysopt-data" type="application/json">(.*?)</script>',
                                dashboard.generate_dashboard_html(snap), re.S)[1])


class RunawayCpuEvidence(unittest.TestCase):
    def test_denied_and_empty_probe_do_not_claim_zero(self):
        for lines, rc in (((ROOT, AGENT), 1), ((), 0)):
            with self.subTest(lines=lines, rc=rc):
                raw = generated_census(lines, rc=rc)
                self.assertEqual(raw["runaway_cpu"]["census_status"], "unavailable")
                self.assertIsNone(raw["runaway_cpu"]["count"])
                self.assertIsNone(raw["runaway_cpu"]["coalition_count"])
                self.assertEqual(resources.summarize_runaway_cpu(raw), {
                    "status": "unavailable", "count": None, "coalition_count": None})
                self.assertIn("Runaway CPU procs: unavailable", cli_text("performance", fixture_snap(raw)))

    def test_complete_census_preserves_real_zero_and_positive_matches(self):
        observed = generated_census()
        self.assertEqual(resources.summarize_runaway_cpu(observed), {
            "status": "observed", "count": 0, "coalition_count": 0})
        self.assertIn("Runaway CPU procs: 0 (observed process sample)", cli_text("performance", fixture_snap(observed)))
        high = generated_census((ROOT, AGENT, row(APP, "120"), row(APP + 1, "110")))
        self.assertEqual(resources.summarize_runaway_cpu(high), {
            "status": "observed", "count": 2, "coalition_count": 1})
        self.assertIn("Runaway CPU procs: 2 (observed process sample)", cli_text("performance", fixture_snap(high)))

    def test_partial_warned_invalid_elapsed_and_incomplete_census_never_publishes_totals(self):
        for lines, stderr in (
            ((ROOT, AGENT, APP_LOW, "missing columns"), ""),
            ((ROOT, AGENT, APP_LOW), "fixture warning"),
            ((ROOT, AGENT, row(APP, cpu="120", elapsed="bad-duration")), ""),
            ((ROOT, APP_LOW), ""),  # no own process
            ((AGENT, APP_LOW), ""),  # no system sentinel
            ((ROOT, AGENT, APP_LOW, APP_LOW), ""),
            ((ROOT, AGENT, row(APP, cpu="-12")), ""),
        ):
            with self.subTest(lines=lines, stderr=stderr):
                raw = generated_census(lines, stderr=stderr)
                self.assertTrue(raw["top_coalitions"])  # partial rows were not removed
                self.assertEqual(raw["runaway_cpu"]["census_status"], "partial")
                self.assertEqual(resources.summarize_runaway_cpu(raw), {
                    "status": "partial", "count": None, "coalition_count": None})
                self.assertIn("Runaway CPU procs: unavailable (incomplete process sample)",
                              cli_text("performance", fixture_snap(raw)))

    def test_legacy_snapshot_and_invalid_observed_totals_are_unavailable(self):
        for proc in (None, {}, {"runaway_cpu": {"count": 0, "coalition_count": 0}},
                     {"total_processes": 3, "total_coalitions": 3,
                      "runaway_cpu": {"census_status": "observed", "count": -1, "coalition_count": 0}},
                     {"total_processes": 3, "total_coalitions": 3,
                      "runaway_cpu": {"census_status": "observed", "count": False, "coalition_count": 0}},
                     {"total_processes": 3, "total_coalitions": 3,
                      "runaway_cpu": {"census_status": "observed", "count": 4, "coalition_count": 0}}):
            with self.subTest(proc=proc):
                snap = fixture_snap(proc)
                self.assertEqual(embedded(snap)["runaway_cpu_evidence"],
                                 {"status": "unavailable", "count": None, "coalition_count": None})
                self.assertIn("Runaway CPU procs: unavailable", cli_text("performance", snap))

    def test_real_per_core_zero_and_missing_deltas_are_distinct(self):
        snap = fixture_snap(generated_census())
        text = cli_text("performance", snap)
        self.assertIn("C0:0%, C1:unavailable, C2:unavailable, C3:6%", text)
        self.assertIn("Runaway CPU procs: 0 (observed process sample)", text)
        snap["cpu_usage"]["cores"] = []
        self.assertIn("Per-Core  : unavailable", cli_text("performance", snap))

    def test_nonfinite_cpu_fields_use_display_null_without_altering_collection(self):
        for invalid in ("nan", "inf", "-inf"):
            with self.subTest(invalid=invalid):
                raw = generated_census((ROOT, AGENT, row(APP, cpu=invalid)))
                snap = fixture_snap(raw)
                snap["cpu_usage"]["cores"][1]["busy_pct"] = float(invalid)
                snap["top_apps"] = [{"cpu_pct": float(invalid)}]
                history = {"telemetry": [{"epoch": 1_800_000_000, "cpu_user_pct": float(invalid),
                                          "cpu_sys_pct": 0, "free_pct": 60}], "cleanup_events": []}
                html = dashboard.generate_dashboard_html(snap, history)
                def no_constants(name):
                    raise AssertionError("Nonstandard JSON constant: " + name)
                data = json.loads(re.search(r'<script id="sysopt-data" type="application/json">(.*?)</script>',
                                            html, re.S)[1], parse_constant=no_constants)
                expected = {"status": "partial", "count": None, "coalition_count": None}
                self.assertEqual(data["runaway_cpu_evidence"], expected)
                self.assertTrue(any(p["cpu_pct"] is None for p in data["snapshot"]["processes"]["top_coalitions"]))
                self.assertTrue(any(p["cpu_pct"] == 0 for p in data["snapshot"]["processes"]["top_coalitions"]))
                self.assertIsNone(data["snapshot"]["cpu_usage"]["cores"][1]["busy_pct"])
                self.assertEqual(data["snapshot"]["cpu_usage"]["cores"][0]["busy_pct"], 0)
                self.assertIsNone(data["snapshot"]["top_apps"][0]["cpu_pct"])
                self.assertIsNone(data["history"]["telemetry"][0]["cpu_user_pct"])
                self.assertTrue(math.isfinite(data["history"]["telemetry"][0]["cpu_sys_pct"]))
                self.assertFalse(math.isfinite(snap["cpu_usage"]["cores"][1]["busy_pct"]))
                self.assertTrue(any(not math.isfinite(p["cpu_pct"]) for p in raw["top_coalitions"]))

    def test_reported_cpu_recommendations_are_potential_not_measured(self):
        procs = generated_census((ROOT, AGENT, row(APP, elapsed="00:45:00",
                                  command="/fixture/build/chrome-headless-shell")))
        # The advice is generated from an eligible fixture record only.
        # We never run the command or signal the invented PID.
        self.assertEqual(len(procs["orphan_candidates"]), 1)
        snap = fixture_snap(procs)
        snap["recommendations"] = predict.build_recommendations(snap)
        self.assertEqual(len(snap["recommendations"]), 1)
        text = cli_text("recommend", snap)
        self.assertIn("potential effect (not measured): RAM + background CPU", text)
        self.assertNotIn("savings=", text)


if __name__ == "__main__":
    unittest.main()
