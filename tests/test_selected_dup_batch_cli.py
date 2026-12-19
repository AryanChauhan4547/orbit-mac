"""Only one app-owned committed batch; no real user files, OS actions or installs."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from sys_optimizer import cli, hardening, perf_plus as pp

class SelectedBatchCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name); self.home=self.base/"home"; self.now=time.time()
        for x in ("Documents","Downloads"):
            (self.home/x).mkdir(parents=True)
        self.undo = self.home/".local"/"share"/"sys-optimizer"/"dev-cache-undo"; self.trash=self.home/".Trash"
        self.cfg = self.base/"state.json"; self.cfg.write_text(json.dumps({"dup_crosscheck_v1":1}))
        self.origin=self.home/"Downloads"/"A-file"; self.keep=self.home/"Documents"/"A-keep"
        self.stage_pair(self.origin,self.keep,b"independent same bytes")
        self.batch = self.generate()
        self.other=self.home/"Downloads"/"B-file"; self.otherkeep=self.home/"Documents"/"B-keep"
        self.stage_pair(self.other,self.otherkeep,b"different exact pair")
        self.second = self.generate()
        self.final = self.undo/self.batch
        self.dest = Path(json.loads(self.final.read_text())["moved"][0]["to"])
        self.compat=mock.patch.object(hardening,"macos_compatibility",return_value={"supported":True})
        self.compat.start(); self.addCleanup(self.compat.stop)

    def stage_pair(self, a,b,data):
        for p in (a,b):
            p.write_bytes(data); os.utime(p,(self.now-86400,self.now-86400))

    def generate(self):
        self.cfg.write_text('{"dup_crosscheck_v1":1}')
        with mock.patch.object(pp,"_file_open_by_process",return_value=False):
            out=pp.dup_clean_cycle(now=self.now,cfg={},home=str(self.home),state_path=str(self.cfg),
                    undo_dir=str(self.undo),trash_dir=str(self.trash),dhash_fn=lambda p:None,dims_fn=lambda p:(0,0))
        self.assertTrue(out["journal_complete"]); self.assertIn("undo_batch",out)
        return out["undo_batch"]

    def command(self,flags,*,direct=False,supported=False):
        env={"HOME":str(self.home),"PATH":os.defpath,"PYTHONPATH":str(ROOT/"src"),
             "PYTHONDONTWRITEBYTECODE":"1","ORBIT_PYTHON":sys.executable}
        if supported:
            script=("from unittest.mock import patch;import sys;from sys_optimizer import cli,hardening; "
                    "m=patch.object(hardening,'macos_compatibility',return_value={'supported':True}); "
                    "m.start();sys.exit(cli.main(sys.argv[1:]))")
            cmd=[sys.executable,"-B","-c",script]
        elif direct:
            cmd=[sys.executable,"-B","-m","sys_optimizer.cli"]
        else:
            cmd=[shutil.which("zsh"),str(ROOT/"bin"/"sys-auto-optimize")]
        out=subprocess.run(cmd+flags,cwd=str(self.home),env=env,capture_output=True,text=True,timeout=15)
        return out.returncode, json.loads(out.stdout) if out.stdout.strip().startswith("{") else out.stderr

    def test_actual_launcher_default_preview_and_direct_confirm_only_own_batch(self):
        before={p:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.home.rglob("*") if p.is_file()}
        for direct in (False,True):
            rc,preview=self.command(["--dup-undo","--batch",self.batch,"--json"],direct=direct)
            self.assertEqual(rc,0,preview); self.assertTrue(preview["dry_run"]); self.assertEqual(preview["eligible"],1)
        self.assertEqual(before,{p:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.home.rglob("*") if p.is_file()})
        normal=self.command(["--dup-undo","--batch",self.batch,"--confirm","--json"],supported=True)
        self.assertEqual(normal[0],0,normal); self.assertEqual(normal[1]["actions"],["dup_restore:1files"])
        self.assertEqual(self.origin.read_bytes(),self.keep.read_bytes()); self.assertFalse(self.other.exists())
        retry=self.command(["--dup-undo","--batch",self.batch,"--confirm","--json"],supported=True)
        self.assertEqual(retry[1]["reason"],"already_restored"); self.assertEqual(retry[1]["actions"],[])

    def test_invalid_paths_aliases_or_combined_operations_never_create_writer_lock(self):
        for value in ("../"+self.batch, str(self.final),".","*","dup-undo-Orbit-dup-../../a.json"):
            for direct in (True,False):
                rc,_=self.command(["--dup-undo","--batch",value,"--confirm","--json"],direct=direct)
                self.assertNotEqual(rc,0,value)
        for direct in (True,False):
            rc,_=self.command(["--dup-undo","--batch",self.batch,"--clean","--confirm","--json"],direct=direct)
            self.assertNotEqual(rc,0)
        self.assertFalse((self.home/".local"/"share"/"sys-optimizer.lock").exists()); self.assertTrue(self.dest.is_file())

    def test_unsupported_and_emergency_confirm_are_no_move(self):
        flags=["--dup-undo","--batch",self.batch,"--confirm","--json"]
        if sys.platform.startswith("linux"):
            self.assertNotEqual(self.command(flags)[0],0)
        with mock.patch.object(pp,"_duplicate_restore_blocked",return_value="emergency_stop"):
            self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)["ok"])
        self.assertTrue(self.dest.is_file()); self.assertFalse(self.origin.exists())

    def test_symlink_manifest_outside_root_or_unsettled_journal_rejected(self):
        other=self.base/"external"; self.final.rename(other); self.final.symlink_to(other)
        self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home))["ok"])
        self.final.unlink(); other.rename(self.final)
        marker=self.undo/pp.DUP_STAGE_PENDING; marker.write_text("{}")
        result=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
        self.assertEqual(result["reason"],"staging_journal_unsettled"); self.assertTrue(self.dest.exists())

    def test_original_parent_symlink_or_new_real_folder_cannot_receive_content(self):
        old=self.base/"relocated"; self.origin.parent.rename(old)
        self.origin.parent.symlink_to(old,target_is_directory=True)
        with mock.patch.object(pp,"_rename_dup_restore_exclusive",side_effect=AssertionError("out of scope")):
            self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)["ok"])
        self.origin.parent.unlink(); self.origin.parent.mkdir()
        with mock.patch.object(pp,"_rename_dup_restore_exclusive",side_effect=AssertionError("substituted folder")):
            self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)["ok"])
        self.assertFalse((old/self.origin.name).exists()); self.assertFalse(self.origin.exists()); self.assertTrue(self.dest.is_file())

    def test_untrusted_extra_moved_row_or_changed_content_cannot_undo(self):
        record=json.loads(self.final.read_text()); row=dict(record["moved"][0]); row["from"]=str(self.base/"outside")
        record["moved"].append(row); record["restore_expected"]["1"]=row["file_identity"]; self.final.write_text(json.dumps(record))
        out=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
        self.assertFalse(out["ok"]); self.assertFalse((self.base/"outside").exists()); self.assertTrue(self.dest.is_file())
        record["moved"].pop(); record["restore_expected"].pop("1"); self.final.write_text(json.dumps(record))
        old=self.dest.stat(); original=self.dest.read_bytes()
        self.dest.write_bytes(b"x"*len(original)); os.utime(self.dest,ns=(old.st_atime_ns,old.st_mtime_ns))
        self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)["ok"])

    def test_lock_contention_occupancy_and_retry_after_write_failure(self):
        lock=self.home/".local"/"share"/"sys-optimizer.lock"
        with lock.open("a+") as handle:
            fcntl.lockf(handle.fileno(),fcntl.LOCK_EX)
            for direct in (False,True):
                rc, out=self.command(["--dup-undo","--batch",self.batch,"--confirm","--json"],direct=direct)
                self.assertNotEqual(rc,0); self.assertEqual(out["reason"],"lock_busy")
        self.origin.write_text("do not overwrite")
        self.assertFalse(pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)["ok"])
        self.assertEqual(self.origin.read_text(),"do not overwrite"); self.origin.rename(self.base/"preserved")
        write=pp._write_cache_undo
        def final_fails(path, data):
            if data.get("selected_undo",{}).get("state")=="complete": raise OSError("fixture: commit failed")
            return write(path,data)
        with mock.patch.object(pp,"_write_cache_undo",side_effect=final_fails):
            result=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
        self.assertFalse(result["ok"]); self.assertTrue(self.origin.is_file())
        done=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
        self.assertTrue(done["ok"]); self.assertEqual(done["actions"],[]); self.assertFalse(self.other.exists())

    def test_final_receipt_barrier_remains_required_on_idempotent_confirm(self):
        sync=pp._fsync_folder
        def unsupported_barrier(folder):
            if (Path(folder)==self.undo and
                    json.loads(self.final.read_text()).get("selected_undo",{}).get("state")=="complete"):
                raise OSError("fixture: receipt directory barrier unavailable")
            return sync(folder)
        with mock.patch.object(pp,"_fsync_folder",side_effect=unsupported_barrier):
            first=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
            self.assertFalse(first["ok"]); self.assertTrue(self.origin.exists())
            with mock.patch.object(pp,"_bound_dup_rename",side_effect=AssertionError("no second move")):
                retry=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
            self.assertFalse(retry["ok"]); self.assertEqual(retry["reason"],"batch_restore_unconfirmed")
            with mock.patch.object(pp,"_fsync_folder",side_effect=AssertionError("preview is read-only")):
                self.assertTrue(pp.restore_selected_dup_batch(self.batch,home=str(self.home))["ok"])
        with mock.patch.object(pp,"_fsync_folder",wraps=sync) as barriers:
            final=pp.restore_selected_dup_batch(self.batch,home=str(self.home),confirm=True)
        self.assertTrue(final["ok"]); self.assertEqual(final["reason"],"already_restored")
        self.assertIn(str(self.undo),[args.args[0] for args in barriers.call_args_list])
        self.assertFalse(self.dest.exists()); self.assertTrue(self.keep.exists())
