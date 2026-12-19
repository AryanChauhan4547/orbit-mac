"""Dashboard regressions using localhost and an isolated pause marker only."""
import concurrent.futures
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock


UI = Path(__file__).resolve().parents[1] / "src" / "orbit_ui"
SPEC = importlib.util.spec_from_file_location("orbit_ui_acceptance_server", UI / "server.py")
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class EmergencyPauseAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = tempfile.TemporaryDirectory(prefix="orbit_ui_acceptance_")
        self.addCleanup(self.fixture.cleanup)
        self.marker = Path(self.fixture.name) / "emergency-disable"
        # No subprocess probes, real history DB, installed paths, or real system actions.
        self.collector = mock.patch.object(server, "collect_live_snapshot", return_value={
            "emergency_paused": False,
            "adaptive": {"protection": {"emergency_paused": {"value": False, "kind": "observed"}}},
        })
        self.collector.start()
        self.addCleanup(self.collector.stop)
        httpd, self.token = server.create_server(
            port=0,
            index_html_path=str(UI / "index.html"),
            emergency_file=str(self.marker),
        )
        self.addCleanup(httpd.server_close)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02},
                                  daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(httpd.shutdown)
        self.base = "http://127.0.0.1:" + str(httpd.server_address[1])

    def request(self, path, method="GET"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(self.base + path, method=method,
                                     headers={"X-Orbit-Token": self.token})
        try:
            rsp = opener.open(req, timeout=5)
        except urllib.error.HTTPError as exc:
            rsp = exc
        with rsp:
            return rsp.status, json.load(rsp)

    def set_pause(self, state):
        return self.request("/api/action/emergency-pause?state=" + state, "POST")

    def test_retries_of_the_same_confirmed_action_cannot_toggle_it(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(self.set_pause, ["paused"] * 8))
        self.assertTrue(all(status == 200 and reply["emergency_paused"]
                            for status, reply in replies))
        self.assertTrue(self.marker.is_file())
        original = self.marker.stat()
        status, payload = self.set_pause("paused")
        self.assertEqual(status, 200)
        self.assertIs(payload["emergency_paused"], True)
        self.assertEqual(original.st_ino, self.marker.stat().st_ino)
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        for _ in range(2):
            status, payload = self.set_pause("resumed")
            self.assertEqual(status, 200)
            self.assertIs(payload["emergency_paused"], False)
            self.assertFalse(self.marker.exists())

    def test_invalid_or_ambiguous_desired_state_does_not_touch_marker(self):
        for state in ("", "toggle", "paused&state=resumed"):
            status, payload = self.set_pause(state)
            self.assertEqual(status, 400)
            self.assertEqual(payload["error"], "invalid_emergency_state")
            self.assertFalse(self.marker.exists())

    def test_unexpected_marker_keeps_pause_on_resume(self):
        # A dangling symlink still counts as present in Orbit's safety gate.
        self.marker.symlink_to(Path(self.fixture.name) / "not-present")
        status, payload = self.set_pause("resumed")
        self.assertEqual(status, 500)
        self.assertFalse(payload["ok"])
        self.assertTrue(self.marker.is_symlink())
        self.assertIs(server.read_emergency_pause(str(self.marker)), True)

    def test_cached_snapshot_never_overrides_current_pause_marker(self):
        status, snap = self.request("/api/snapshot")
        self.assertEqual(status, 200)
        self.assertIs(snap["emergency_paused"], False)
        # Simulate an explicit terminal pause while old telemetry is cached.
        self.marker.touch()
        status, snap = self.request("/api/snapshot")
        self.assertEqual(status, 200)
        self.assertEqual(snap["cache_status"], "hit")
        self.assertIs(snap["emergency_paused"], True)
        self.assertEqual(snap["adaptive"]["protection"]["emergency_paused"],
                         {"value": True, "kind": "observed"})

    def test_unreadable_marker_is_reported_as_unknown(self):
        with mock.patch.object(server.os, "lstat", side_effect=PermissionError("fixture")):
            status, snap = self.request("/api/snapshot")
        self.assertEqual(status, 200)
        self.assertIsNone(snap["emergency_paused"])
        self.assertEqual(snap["adaptive"]["protection"]["emergency_paused"],
                         {"value": None, "kind": "unavailable"})


class FrontendAcceptanceTests(unittest.TestCase):
    def test_history_status_is_accessible_and_range_control_uses_guarded_loader(self):
        html = (UI / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="history-status" class="sub mono" role="status"', html)
        self.assertIn('data-range="24h" class="active" aria-pressed="true"', html)
        control = html.split('document.getElementById("range-seg").onclick =', 1)[1]
        control = control.split('document.getElementById("ev-tabs").onclick =', 1)[0]
        self.assertIn("refreshHistory();", control)
        self.assertNotIn("renderHistory", control)


if __name__ == "__main__":
    unittest.main()
