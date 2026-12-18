"""v2.5.4 regression: signed manifest version is bound to the installer.

Mislabel / downgrade / replay / tampered / unsigned installs must abort
before any write; a valid signed payload must pass verification.
Synthetic fake HOME only; never touches real user data.
"""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
INSTALL = REPO / "scripts" / "install.sh"


def run_install(home, env_extra=None, args=("--dry-run", "--no-launchd")):
    env = dict(os.environ, HOME=str(home))
    env.pop("ORBIT_VERSION", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(["bash", str(INSTALL), *args], env=env,
                          capture_output=True, text=True, timeout=120)


class VersionBindingTests(unittest.TestCase):
    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="orbit-v254-"))

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def test_valid_signed_payload_passes(self):
        r = run_install(self.home)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("VERIFY OK: version=2.5.4", r.stdout)

    def test_env_mislabel_aborts(self):
        r = run_install(self.home, {"ORBIT_VERSION": "9.9.9"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mislabelled", r.stderr)

    def test_env_downgrade_label_aborts(self):
        r = run_install(self.home, {"ORBIT_VERSION": "2.5.2"})
        self.assertNotEqual(r.returncode, 0)

    def test_anti_downgrade_against_newer_install(self):
        share = self.home / ".local/share/sys-optimizer"
        share.mkdir(parents=True)
        (share / "installed-version.txt").write_text("9.9.9\n")
        # Even claiming to be 9.9.9 via env cannot bypass: mislabel abort.
        r = run_install(self.home, {"ORBIT_VERSION": "9.9.9"})
        self.assertNotEqual(r.returncode, 0)
        # And honest 2.5.4 over a newer install is refused as downgrade.
        r = run_install(self.home)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing downgrade", r.stderr)

    def test_tampered_manifest_version_aborts(self):
        manifest = json.loads((REPO / "orbit-manifest.json").read_text())
        manifest["version"] = "9.9.9"  # signature no longer matches
        bad = self.home / "bad-manifest.json"
        bad.write_text(json.dumps(manifest))
        r = run_install(self.home, args=("--dry-run", "--no-launchd",
                                         "--manifest", str(bad)))
        self.assertNotEqual(r.returncode, 0)

    def test_unsigned_manifest_aborts(self):
        manifest = json.loads((REPO / "orbit-manifest.json").read_text())
        manifest.pop("signature_hex", None)
        bad = self.home / "unsigned-manifest.json"
        bad.write_text(json.dumps(manifest))
        r = run_install(self.home, args=("--dry-run", "--no-launchd",
                                         "--manifest", str(bad)))
        self.assertNotEqual(r.returncode, 0)

    def test_no_writes_on_abort(self):
        r = run_install(self.home, {"ORBIT_VERSION": "9.9.9"},
                        args=("--no-launchd",))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.home / ".local/lib/sys_optimizer").exists())


if __name__ == "__main__":
    unittest.main()
