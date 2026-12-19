"""App-protection pre-quit gate for RAM-guard idle-app graceful quit.

A candidate must clear frontmost / unsaved-work / active-child /
network / download / build / agent-task checks; a definite signal or
an uncertain probe means notify instead of quit. Protected apps
(Codex/ChatGPT/Cursor/Antigravity/Muse/AI agents/Apple system) are
never quit even if allowlisted.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import perf_plus as pp
from idle_guard_fixture import freeze, history, sample

NOW = 1_800_000_000.0
CLEAN_PROBE = {"children": [], "established_connections": 0,
               "has_unsaved_changes": False, "uncertain": []}


def row(name="Safari.app", key="coalition:safari:1", mb=1800.0,
        category="browser", **extra):
    r = {"name": name, "coalition_key": key,
         "phys_footprint_mb": mb, "cpu_pct": 0.5, "category": category}
    r.update(extra)
    return sample(r,NOW)


class AssessProtectionTests(unittest.TestCase):
    def assess(self, r, frontmost="Finder", probe=None, **kw):
        return pp.assess_app_quit_protection(
            r, frontmost=frontmost, probe=probe, **kw)

    def test_clean_candidate_safe(self):
        a = self.assess(row(), probe=dict(CLEAN_PROBE),
                        require_known_frontmost=True)
        self.assertTrue(a["safe_to_quit"])
        self.assertEqual(a["decision"], "quit")

    def test_frontmost_and_unknown_frontmost(self):
        a = self.assess(row(), frontmost="Safari")
        self.assertIn("frontmost", a["reasons"])
        self.assertFalse(a["safe_to_quit"])
        a = self.assess(row(), frontmost="",
                        require_known_frontmost=True)
        self.assertIn("frontmost_unknown", a["uncertain"])
        self.assertEqual(a["decision"], "notify")

    def test_unsaved_download_build_agent_signals(self):
        cases = [
            ({"has_unsaved_changes": True}, "unsaved_work"),
            ({"dirty_documents": 2}, "unsaved_work"),
            ({"active_downloads": 1}, "download_task"),
            ({"partial_download_active": True}, "download_task"),
            ({"build_running": True}, "build_task"),
            ({"active_agent_task": True}, "agent_task"),
            ({"network_active": True}, "network_activity"),
            ({"playback_active": True}, "media_playback"),
            ({"has_active_children": True}, "active_child_process"),
            ({"protection_uncertain": True}, "protection_uncertain"),
        ]
        for extra, reason in cases:
            a = self.assess(row(**extra))
            self.assertFalse(a["safe_to_quit"], extra)
            self.assertTrue(
                reason in a["reasons"] or reason in a["uncertain"],
                (extra, a))

    def test_child_command_classification(self):
        cases = [
            ("/usr/local/bin/claude --resume", "agent_task"),
            ("/opt/homebrew/bin/codex exec", "agent_task"),
            ("curl -O https://example.com/big.zip", "download_task"),
            ("git clone https://example.com/repo", "download_task"),
            ("xcodebuild -scheme App build", "build_task"),
            ("make -j8", "build_task"),
            ("npm run build", "build_task"),
            ("node server.js", "active_child_process"),
            ("ffmpeg -i in.mov out.mp4", "build_task"),
        ]
        for cmd, reason in cases:
            a = self.assess(row("Terminal", category="dev"),
                            probe={"children": [
                                {"command": cmd, "cpu_pct": 3.0}]})
            self.assertIn(reason, a["reasons"], cmd)

    def test_helpers_and_idle_shell_do_not_block(self):
        a = self.assess(row(), probe={"children": [
            {"command": "/System/Library/Frameworks/WebKit.framework/"
                        "XPCServices/com.apple.WebKit.WebContent.xpc/"
                        "Contents/MacOS/com.apple.WebKit.WebContent",
             "cpu_pct": 1.0},
            {"command": "/Applications/Google Chrome.app/Contents/"
                        "Frameworks/Google Chrome Helper.app/Contents/"
                        "MacOS/Google Chrome Helper --type=renderer",
             "cpu_pct": 0.5},
            {"command": "-zsh", "cpu_pct": 0.0},
        ], "established_connections": 5})
        self.assertTrue(a["safe_to_quit"], a)

    def test_network_activity_rules(self):
        # Rate/delta signals block any app.
        a = self.assess(row(), probe={"network_bytes_per_sec": 200000})
        self.assertIn("network_activity", a["reasons"])
        a = self.assess(row(), probe={"net_bytes_delta": 5_000_000})
        self.assertIn("network_activity", a["reasons"])
        # Established connections: browser keep-alive is not activity,
        # but media streaming / terminal SSH is.
        a = self.assess(row(), probe={"established_connections": 5})
        self.assertTrue(a["safe_to_quit"], a)
        a = self.assess(row("Spotify", category="media"),
                        probe={"established_connections": 2})
        self.assertIn("network_activity", a["reasons"])
        a = self.assess(row("Terminal", category="dev"),
                        probe={"established_connections": 1})
        self.assertIn("network_activity", a["reasons"])

    def test_protected_never_quit(self):
        for name in ("Codex", "ChatGPT", "ChatGPT Atlas", "Cursor",
                     "Antigravity", "Muse", "Claude", "Claude Code",
                     "Gemini", "Grok Build", "Copilot", "Windsurf",
                     "Finder", "WindowServer", "Dock", "kernel_task",
                     "launchd", "Control Centre", "coreaudiod"):
            a = self.assess(row(name, category="dev"),
                            probe=dict(CLEAN_PROBE))
            self.assertIn("protected_app", a["reasons"], name)
        a = self.assess(row("SomeApp", category="dev",
                            bundle_id="com.anthropic.claudefordesktop"))
        self.assertIn("protected_app", a["reasons"])
        for category in ("system", "cli_agent"):
            a = self.assess(row("SomeApp", category=category))
            self.assertIn("protected_app", a["reasons"], category)
        # Siri keeps its explicit user exception.
        a = self.assess(row("Siri", category="system"),
                        probe=dict(CLEAN_PROBE))
        self.assertNotIn("protected_app", a["reasons"])


class SelectProtectionTests(unittest.TestCase):
    def setUp(self):freeze(self,NOW)
    def idle(self, *keys):
        return {k:history(k,NOW) for k in keys}

    def test_blocked_candidate_skipped_for_next_safe(self):
        procs = {"top_coalitions": [
            row(downloading=True),
            row("Spotify", key="coalition:spotify:2", mb=900.0,
                category="media"),
        ]}
        cand = pp.select_ram_guard_quit_candidate(
            procs, self.idle("coalition:safari:1", "coalition:spotify:2"),
            NOW, ["Safari", "Spotify"], frontmost="Finder",
            free_pct=25, pressure=1)
        self.assertEqual(cand["display_name"], "Spotify")

    def test_only_blocked_candidate_selects_none(self):
        procs = {"top_coalitions": [row(has_unsaved_changes=True)]}
        cand = pp.select_ram_guard_quit_candidate(
            procs, self.idle("coalition:safari:1"), NOW, ["Safari"],
            frontmost="Finder", free_pct=25, pressure=1)
        self.assertIsNone(cand)


class CycleProtectionTests(unittest.TestCase):
    def setUp(self):freeze(self,NOW)
    def cycle(self, tmp, **kw):
        notes, quits = [], []
        defaults = dict(
            now=NOW, processes={"top_coalitions": [row()]},
            pressure=1, free_pct=25, cfg={}, frontmost="Finder",
            notify_fn=lambda t, b: notes.append((t, b)),
            quit_runner=lambda argv: quits.append(argv) or 0,
            protection_probe=lambda cand: dict(CLEAN_PROBE),
            state_path=os.path.join(tmp, "rg_state.json"),
            allowlist_path=os.path.join(tmp, "allow.json"),
            idle_state_path=os.path.join(tmp, "idle.json"))
        defaults.update(kw)
        with open(defaults["idle_state_path"], "w") as fh:
            json.dump({"coalition:safari:1":
                       history("coalition:safari:1",NOW)}, fh)
        return pp.ram_guard_cycle(**defaults), notes, quits

    def test_clean_probe_still_quits(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, notes, quits = self.cycle(tmp)
            self.assertEqual(len(quits), 1)
            self.assertTrue(r["protection"]["safe_to_quit"])
            self.assertIsNone(r["blocked_candidate"])

    def test_blocked_probe_notifies_instead_of_quit_and_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocked = lambda cand: {"has_unsaved_changes": True,
                                    "children": [], "uncertain": []}
            r, notes, quits = self.cycle(tmp, protection_probe=blocked)
            self.assertEqual(quits, [])
            self.assertIn("ram_guard_protect_notify:Safari:unsaved_work",
                          r["actions"])
            self.assertEqual(r["blocked_candidate"]["display_name"],
                             "Safari")
            # Merged with the RAM alert into a single notification.
            self.assertEqual(len(notes), 1)
            self.assertIn("band nahi kiya", notes[0][1])
            # Second cycle inside cooldown: no repeat notify.
            r2, notes2, quits2 = self.cycle(
                tmp, now=NOW + 300, protection_probe=blocked)
            self.assertEqual(quits2, [])
            self.assertEqual(notes2, [])
            self.assertFalse(any("protect_notify" in a
                                 for a in r2["actions"]))

    def test_row_level_blocked_notifies_without_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            procs = {"top_coalitions": [row(downloading=True)]}
            r, notes, quits = self.cycle(tmp, processes=procs)
            self.assertEqual(quits, [])
            self.assertIn(
                "ram_guard_protect_notify:Safari:download_task",
                r["actions"])
            self.assertEqual(len(notes), 1)

    def test_uncertain_frontmost_notifies_instead_of_quit(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, notes, quits = self.cycle(tmp, frontmost="")
            self.assertEqual(quits, [])
            self.assertIn(
                "ram_guard_protect_notify:Safari:frontmost_unknown",
                r["actions"])
            self.assertEqual(len(notes), 1)

    def test_probe_failure_is_uncertain_not_quit(self):
        def boom(cand):
            raise RuntimeError("probe exploded")
        with tempfile.TemporaryDirectory() as tmp:
            r, notes, quits = self.cycle(tmp, protection_probe=boom)
            self.assertEqual(quits, [])
            self.assertIn("probe_failed", r["protection"]["uncertain"])
            self.assertEqual(len(notes), 1)

    def test_dry_run_blocked_reports_would_notify(self):
        with tempfile.TemporaryDirectory() as tmp:
            r, notes, quits = self.cycle(
                tmp, dry_run=True,
                protection_probe=lambda cand: {"building": True})
            self.assertEqual(quits, [])
            self.assertEqual(notes, [])
            self.assertIn(
                "ram_guard_would_protect_notify:Safari:build_task",
                r["actions"])


class LiveProbeTests(unittest.TestCase):
    def runner(self, ps_out="", ps_rc=0, lsof_out="", lsof_rc=1,
               osa_out="", osa_rc=1):
        def run(argv, timeout=6.0):
            prog = os.path.basename(argv[0])
            if prog == "ps":
                return ps_rc, ("1 0 0 /sbin/launchd\n{} 1 0 /fixture/runner\n".format(os.getpid()) + ps_out if ps_out else "")
            if prog == "lsof":
                return lsof_rc, lsof_out
            if prog == "osascript":
                return osa_rc, osa_out
            return 1, ""
        return run

    def test_terminal_build_child_detected(self):
        ps = (
            "100 1 0.5 /System/Applications/Utilities/Terminal.app/"
            "Contents/MacOS/Terminal\n"
            "101 100 0.0 -zsh\n"
            "102 101 25.0 xcodebuild -scheme App build\n")
        cand = {"name": "Terminal", "display_name": "Terminal",
                "category": "dev", "pids": [100]}
        with tempfile.TemporaryDirectory() as home:
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder", runner=self.runner(ps),
                home=home, now=NOW)
        a = pp.assess_app_quit_protection(
            cand, frontmost="Finder", probe=probe,
            require_known_frontmost=True)
        self.assertIn("build_task", a["reasons"])
        self.assertFalse(a["safe_to_quit"])

    def test_safari_partial_download_recent_vs_stale(self):
        ps = (
            "200 1 0.5 /Applications/Safari.app/Contents/MacOS/Safari\n"
            "201 200 0.5 /System/Library/Frameworks/WebKit.framework/"
            "XPCServices/com.apple.WebKit.WebContent.xpc/Contents/"
            "MacOS/com.apple.WebKit.WebContent\n")
        cand = {"name": "Safari.app", "display_name": "Safari",
                "category": "browser", "pids": [200],
                "bundle_id": "com.apple.Safari"}
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, "Downloads"))
            partial = os.path.join(home, "Downloads", "big.zip.download")
            with open(partial, "wb") as fh:
                fh.write(b"x")
            os.utime(partial, (NOW - 60, NOW - 60))
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner(ps, lsof_out="p200\np201\n",
                                   lsof_rc=0),
                home=home, now=NOW)
            a = pp.assess_app_quit_protection(
                cand, frontmost="Finder", probe=probe,
                require_known_frontmost=True)
            self.assertIn("download_task", a["reasons"])
            # Stale partial from a long-dead download does not block.
            os.utime(partial, (NOW - 10000, NOW - 10000))
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner(ps, lsof_out="p200\n", lsof_rc=0),
                home=home, now=NOW)
            a = pp.assess_app_quit_protection(
                cand, frontmost="Finder", probe=probe,
                require_known_frontmost=True)
            self.assertTrue(a["safe_to_quit"], a)

    def test_xcode_unsaved_document_detected(self):
        ps = ("300 1 0.5 /Applications/Xcode.app/Contents/MacOS/Xcode\n")
        cand = {"name": "Xcode", "display_name": "Xcode",
                "category": "dev", "pids": [300]}
        with tempfile.TemporaryDirectory() as home:
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner(ps, osa_out="true, false", osa_rc=0),
                home=home, now=NOW)
        a = pp.assess_app_quit_protection(
            cand, frontmost="Finder", probe=probe,
            require_known_frontmost=True)
        self.assertIn("unsaved_work", a["reasons"])

    def test_xcodebuild_inside_bundle_detected(self):
        # xcodebuild lives inside Xcode.app, so bundle-path matching
        # makes it a probe root rather than a descendant; it must
        # still classify as a build task.
        ps = (
            "300 1 0.5 /Applications/Xcode.app/Contents/MacOS/Xcode\n"
            "301 300 40.0 /Applications/Xcode.app/Contents/Developer/"
            "usr/bin/xcodebuild -scheme App build\n")
        cand = {"name": "Xcode", "display_name": "Xcode",
                "category": "dev", "pids": [300]}
        with tempfile.TemporaryDirectory() as home:
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner(ps, osa_out="false", osa_rc=0),
                home=home, now=NOW)
        a = pp.assess_app_quit_protection(
            cand, frontmost="Finder", probe=probe,
            require_known_frontmost=True)
        self.assertIn("build_task", a["reasons"])

    def test_ps_failure_and_missing_app_are_uncertain(self):
        cand = {"name": "Safari.app", "display_name": "Safari",
                "category": "browser", "pids": [200]}
        with tempfile.TemporaryDirectory() as home:
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner(ps_rc=1), home=home, now=NOW)
            self.assertIn("child_processes_unknown", probe["uncertain"])
            probe = pp.probe_app_quit_protection(
                cand, frontmost="Finder",
                runner=self.runner("999 1 0.5 /usr/libexec/otherd\n"),
                home=home, now=NOW)
            self.assertIn("app_process_not_found", probe["uncertain"])
            a = pp.assess_app_quit_protection(
                cand, frontmost="Finder", probe=probe,
                require_known_frontmost=True)
            self.assertEqual(a["decision"], "notify")


if __name__ == "__main__":
    unittest.main()
