"""Quick install stages only in its own temp directory; no actual install or network."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class QuickInstallStagingTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.handle = self.root / "existing"
        self.staging = self.root / "temp"
        self.staging.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.repo = self.root / "tagged-local-fixture"
        self.repo.mkdir()
        self.env = {"HOME": str(self.home), "TMPDIR": str(self.staging), "PATH": os.defpath,
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                    "GIT_ALLOW_PROTOCOL": "file", "ORBIT_VERSION": "2.5.5",
                    "ORBIT_REPO_URL": self.repo.as_uri(), "ORBIT_SRC_DIR": str(self.handle)}
        self.git("init", "-q", cwd=self.repo)
        (self.repo / "scripts").mkdir()
        (self.repo / "tracked.txt").write_text("release fixture content\n", encoding="utf-8")
        (self.repo / "scripts" / "install.sh").write_text(
            '#!/bin/sh\nprintf "TEST_ONLY_HANDOFF=%s\\n" "$0"\nexit 37\n', encoding="utf-8")
        self.git("add", ".", cwd=self.repo)
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "synthetic installer that exits without making changes", cwd=self.repo)
        self.git("tag", "v2.5.5", cwd=self.repo)

    def git(self, *args, cwd):
        return subprocess.check_output(["git", *args], cwd=cwd, env=self.env, text=True, timeout=20)

    def invoke(self):
        return subprocess.run(["bash", str(ROOT / "scripts/quick-install.sh")], cwd=self.home,
                              env=self.env, capture_output=True, text=True, timeout=20)

    def assert_temp_handoff(self, result):
        # Exit 37 is from an inert fixture, not an installed or signed artifact.
        self.assertEqual(result.returncode, 37, (result.stdout, result.stderr))
        [handoff] = [s.partition("=")[2] for s in result.stdout.splitlines()
                     if s.startswith("TEST_ONLY_HANDOFF=")]
        self.assertIn(self.staging, Path(handoff).parents)
        self.assertFalse(Path(handoff).exists())
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_modified_checkout_is_never_fetched_reset_or_written(self):
        self.git("clone", "-q", self.repo.as_uri(), str(self.handle), cwd=self.home)
        edited = self.handle / "tracked.txt"
        edited.write_text("local edits must survive\n", encoding="utf-8")
        head_before = self.git("rev-parse", "--symbolic-full-name", "HEAD", cwd=self.handle)
        result = self.invoke()
        self.assertEqual(edited.read_text(), "local edits must survive\n")
        self.assertEqual(self.git("rev-parse", "--symbolic-full-name", "HEAD", cwd=self.handle), head_before)
        self.assert_temp_handoff(result)

    def test_existing_marker_does_not_authorize_replacing_directory(self):
        self.handle.mkdir()
        (self.handle / ".orbit-src-marker").touch()
        sentinel = self.handle / "keep.txt"
        sentinel.write_text("keep", encoding="utf-8")
        result = self.invoke()
        self.assertTrue(sentinel.is_file())
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual({f.name for f in self.handle.iterdir()}, {".orbit-src-marker", "keep.txt"})
        self.assert_temp_handoff(result)

    def test_missing_tag_never_touches_user_directory_or_leaks_stage(self):
        self.handle.mkdir()
        keep = self.handle / "keep.txt"
        keep.write_text("keep", encoding="utf-8")
        self.env["ORBIT_VERSION"] = "9.9.9"
        out = self.invoke()
        self.assertNotEqual(out.returncode, 0)
        self.assertNotIn("TEST_ONLY_HANDOFF=", out.stdout)
        self.assertEqual(list(self.handle.iterdir()), [keep])
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_absent_prior_source_is_not_created(self):
        self.assert_temp_handoff(self.invoke())
        self.assertFalse(self.handle.exists())


if __name__ == "__main__":
    unittest.main()
