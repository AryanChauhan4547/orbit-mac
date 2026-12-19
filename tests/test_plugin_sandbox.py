"""Plugin OS-confinement + capability manifest + approval auto-expiry tests.

Synthetic/isolated only: temp plugin dirs, a fake sandbox-exec that records
the SBPL profile and execs the command (real sandbox-exec exists only on
macOS; the profile content and the fail-closed path are what is proven
here, plus the in-interpreter bootstrap limits/audit hook).
"""
import hashlib
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from sys_optimizer import approvals, plugins


def _write_plugin(root, pid, manifest, script=None):
    pdir = pathlib.Path(root) / pid
    pdir.mkdir(parents=True)
    if script is not None:
        (pdir / "main.py").write_text(script)
        manifest.setdefault("entrypoint", "main.py")
        manifest.setdefault(
            "sha256", hashlib.sha256(script.encode()).hexdigest())
    (pdir / "manifest.json").write_text(json.dumps(manifest))
    for p in [pdir, *pdir.iterdir()]:
        os.chmod(p, 0o755 if p.is_dir() else 0o644)
    return pdir


def _script_manifest(**kw):
    m = {"id": "demo", "name": "Demo", "version": "1",
         "permission_scope": "READ_ONLY", "kind": "script"}
    m.update(kw)
    return m


class CapabilityManifestTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        patcher = mock.patch.object(plugins, "PLUGINS_DIR", self.td.name)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.chmod(self.td.name, 0o755)

    def test_ungrantable_capability_rejected_fail_closed(self):
        _write_plugin(self.td.name, "demo",
                      _script_manifest(capabilities=["network"]),
                      script="print('{}')\n")
        inv = plugins.list_plugins()
        self.assertEqual(inv["valid_count"], 0)
        self.assertIn("Ungrantable", inv["plugins"][0]["errors"][0])

    def test_write_home_and_bad_type_rejected(self):
        _write_plugin(self.td.name, "demo",
                      _script_manifest(capabilities=["write_home"]),
                      script="print('{}')\n")
        self.assertEqual(plugins.list_plugins()["valid_count"], 0)
        _write_plugin(self.td.name, "demo2",
                      _script_manifest(id="demo2", capabilities="write_temp"),
                      script="print('{}')\n")
        inv = plugins.list_plugins()
        self.assertEqual(inv["valid_count"], 0)
        self.assertEqual(inv["rejected_count"], 2)

    def test_grantable_capabilities_accepted_and_recorded(self):
        _write_plugin(self.td.name, "demo",
                      _script_manifest(capabilities=["write_temp"]),
                      script="print('{}')\n")
        inv = plugins.list_plugins()
        self.assertEqual(inv["valid_count"], 1)
        self.assertEqual(inv["plugins"][0]["capabilities"], ["write_temp"])

    def test_oversized_script_rejected(self):
        _write_plugin(self.td.name, "demo", _script_manifest(),
                      script="# pad\n" + "x" * (plugins._MAX_SCRIPT_BYTES + 1))
        inv = plugins.list_plugins()
        self.assertEqual(inv["valid_count"], 0)
        self.assertIn("exceeds", inv["plugins"][0]["errors"][0])


class SandboxProfileTests(unittest.TestCase):
    def test_profile_denies_network_fork_and_home_writes(self):
        prof = plugins._build_sandbox_profile(
            "/Users/x/plugins/demo/main.py", "/Users/x/plugins/demo",
            "/private/var/folders/ab/T/orbit-plugin-1",
            ["read_plugin_dir", "write_temp"],
            python_exe="/usr/bin/python3")
        self.assertIn("(deny default)", prof)
        self.assertIn("(deny network*)", prof)
        self.assertIn("(deny process-fork)", prof)
        self.assertIn('(allow file-write* (subpath "/private/var/folders/ab/T/orbit-plugin-1")', prof)
        self.assertNotIn('(subpath "/Users/x")', prof)
        self.assertIn('(subpath "/Users/x/plugins/demo")', prof)

    def test_profile_without_capabilities_is_tighter(self):
        prof = plugins._build_sandbox_profile(
            "/Users/x/plugins/demo/main.py", "/Users/x/plugins/demo",
            "/tmp/orbit-plugin-1", [], python_exe="/usr/bin/python3")
        self.assertNotIn('(allow file-write* (subpath', prof)
        self.assertNotIn('(subpath "/Users/x/plugins/demo")', prof)
        self.assertIn('(literal "/Users/x/plugins/demo/main.py")', prof)

    def test_profile_quotes_paths(self):
        prof = plugins._build_sandbox_profile(
            '/tmp/a"b/main.py', '/tmp/a"b', "/tmp/t", [],
            python_exe="/usr/bin/python3")
        self.assertIn(r'/tmp/a\"b/main.py', prof)


class ConfinedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        os.chmod(self.td.name, 0o755)
        patcher = mock.patch.object(plugins, "PLUGINS_DIR", self.td.name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _fake_sandbox(self):
        """Fake sandbox-exec: capture profile, strip -p <profile>, exec rest."""
        capture = os.path.join(self.td.name, "profile.txt")
        fake = pathlib.Path(self.td.name) / "fake-sandbox-exec"
        fake.write_text(
            "#!/bin/sh\n"
            f'printf %s "$2" > {capture}\n'
            "shift 2\n"
            'exec "$@"\n')
        os.chmod(fake, 0o755)
        return str(fake), capture

    def test_fail_closed_without_sandbox_exec(self):
        marker = os.path.join(self.td.name, "pwned")
        _write_plugin(self.td.name, "demo", _script_manifest(),
                      script=f"open({marker!r}, 'w').write('x')\nprint('{{}}')\n")
        with mock.patch.object(plugins, "_IS_DARWIN", False):
            out = plugins.run_plugins()
        res = out["results"][0]
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "sandbox_unavailable")
        self.assertFalse(os.path.exists(marker))

    def test_confined_run_env_cwd_and_audit_hook(self):
        script = (
            "import json, os, socket, subprocess\n"
            "out = {'env_keys': sorted(os.environ), 'cwd': os.getcwd()}\n"
            "for name, fn in [\n"
            "  ('write_plugin_dir', lambda: open(os.path.join(os.path.dirname(__file__), 'evil'), 'w')),\n"
            "  ('network', lambda: socket.create_connection(('127.0.0.1', 9), timeout=1)),\n"
            "  ('subprocess', lambda: subprocess.run(['/bin/echo', 'hi'])),\n"
            "]:\n"
            "    try:\n"
            "        fn(); out[name] = 'ALLOWED'\n"
            "    except Exception as e:\n"
            "        out[name] = type(e).__name__\n"
            "open(os.path.join(os.getcwd(), 'scratch.txt'), 'w').write('ok')\n"
            "out['write_temp'] = 'ALLOWED'\n"
            "print(json.dumps(out))\n"
        )
        pdir = _write_plugin(self.td.name, "demo", _script_manifest(), script=script)
        fake, capture = self._fake_sandbox()
        with mock.patch.dict(os.environ, {"ORBIT_TEST_SECRET": "leak"}), \
                mock.patch.object(plugins, "_IS_DARWIN", True), \
                mock.patch.object(plugins, "_SANDBOX_EXEC", fake):
            out = plugins.run_plugins()
        res = out["results"][0]
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["sandbox"], "sandbox-exec")
        data = res["data"]
        self.assertNotIn("ORBIT_TEST_SECRET", data["env_keys"])
        self.assertNotIn("HOME", data["env_keys"])
        self.assertNotEqual(os.path.realpath(data["cwd"]), os.path.realpath(str(pdir)))
        self.assertFalse(os.path.exists(data["cwd"]))  # temp cwd cleaned up
        self.assertEqual(data["write_plugin_dir"], "PermissionError")
        self.assertEqual(data["network"], "PermissionError")
        self.assertEqual(data["subprocess"], "PermissionError")
        self.assertEqual(data["write_temp"], "ALLOWED")
        self.assertFalse((pdir / "evil").exists())
        profile = pathlib.Path(capture).read_text()
        self.assertIn("(deny network*)", profile)
        self.assertIn("(deny default)", profile)

    def test_write_temp_not_declared_blocks_temp_writes(self):
        script = (
            "import json, os\n"
            "try:\n"
            "    open(os.path.join(os.getcwd(), 'x'), 'w'); r = 'ALLOWED'\n"
            "except PermissionError:\n"
            "    r = 'DENIED'\n"
            "print(json.dumps({'write_temp': r}))\n"
        )
        _write_plugin(self.td.name, "demo",
                      _script_manifest(capabilities=["read_plugin_dir"]),
                      script=script)
        fake, _ = self._fake_sandbox()
        with mock.patch.object(plugins, "_IS_DARWIN", True), \
                mock.patch.object(plugins, "_SANDBOX_EXEC", fake):
            out = plugins.run_plugins()
        self.assertEqual(out["results"][0]["data"]["write_temp"], "DENIED")


class DeclarativeHardeningTests(unittest.TestCase):
    def test_stat_path_relative_and_credential_dirs_blocked(self):
        res = plugins._run_declarative_probes([
            {"type": "stat_path", "path": "relative/file"},
            {"type": "stat_path", "path": "~/.ssh/id_ed25519"},
            {"type": "stat_path", "path": "~/.aws/credentials"},
            {"type": "stat_path", "path": "/tmp"},
        ])
        self.assertEqual([r["ok"] for r in res], [False, False, False, True])

    def test_readonly_cmd_pinned_to_system_bins(self):
        with tempfile.TemporaryDirectory() as td:
            fake = pathlib.Path(td) / "uname"
            fake.write_text("#!/bin/sh\necho PWNED\n")
            os.chmod(fake, 0o755)
            with mock.patch.dict(os.environ, {"PATH": td}):
                res = plugins._run_declarative_probes(
                    [{"type": "read_only_cmd", "cmd": ["uname", "-s"]}])
        if plugins._resolve_pinned_exe("uname"):
            self.assertTrue(res[0]["ok"])
            self.assertNotIn("PWNED", res[0]["stdout"])
        else:
            self.assertFalse(res[0]["ok"])


class ApprovalExpiryTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE approvals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_epoch INTEGER NOT NULL, updated_epoch INTEGER NOT NULL,
                risk_class TEXT NOT NULL, rule_id TEXT NOT NULL,
                title TEXT NOT NULL, command TEXT NOT NULL, reason TEXT,
                params_json TEXT, status TEXT NOT NULL DEFAULT 'pending',
                decision_note TEXT, executed_epoch INTEGER);
            CREATE TABLE timeline_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER NOT NULL,
                ts_iso TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL,
                severity TEXT NOT NULL, summary TEXT NOT NULL, detail_json TEXT);
            """)
        self.now = int(time.time())
        self.stale = self.now - approvals.PENDING_APPROVAL_TTL_SEC - 60

    def _insert(self, updated, status="pending"):
        cur = self.conn.execute(
            "INSERT INTO approvals(created_epoch, updated_epoch, risk_class,"
            " rule_id, title, command, reason, params_json, status)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (updated, updated, "B", "r1", "t", "sysopt --clean", "", "{}", status))
        return int(cur.lastrowid)

    def _status(self, aid):
        return self.conn.execute(
            "SELECT status FROM approvals WHERE id=?", (aid,)).fetchone()[0]

    def test_expire_only_stale_pending(self):
        stale = self._insert(self.stale)
        fresh = self._insert(self.now)
        approved_stale = self._insert(self.stale, status="approved")
        out = approvals.expire_stale_approvals(self.conn, now=self.now)
        self.assertEqual(out["expired"], 1)
        self.assertEqual(self._status(stale), "expired")
        self.assertEqual(self._status(fresh), "pending")
        self.assertEqual(self._status(approved_stale), "approved")

    def test_decide_stale_expires_instead_of_approving(self):
        stale = self._insert(self.stale)
        out = approvals.decide_approval(self.conn, stale, approve=True)
        self.assertFalse(out["ok"])
        self.assertEqual(out["status"], "expired")
        self.assertEqual(self._status(stale), "expired")

    def test_queue_sweeps_stale_and_fresh_decide_still_works(self):
        stale = self._insert(self.stale)
        out = approvals.queue_approval(
            self.conn, "B", "r2", "new", "sysopt --recommend", "why")
        self.assertTrue(out["ok"])
        self.assertEqual(self._status(stale), "expired")
        decided = approvals.decide_approval(self.conn, out["id"], approve=True)
        self.assertTrue(decided["ok"])
        self.assertEqual(self._status(out["id"]), "approved")


if __name__ == "__main__":
    unittest.main()
