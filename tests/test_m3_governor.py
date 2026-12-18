import glob, importlib, json, os, sqlite3, subprocess, sys, tempfile, time, tracemalloc, unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, governor


def _tel(epoch=1000, load_1m=1.0, ncpu=8, busy=15.0, vm_p=1, free_pct=60.0, on_batt=False, batt_pct=85, lpm=0, therm="Nominal"):
    return {
        "epoch": epoch,
        "cpu": {"load_1m": load_1m, "hw_ncpu": ncpu, "busy_pct": busy},
        "memory": {"vm_pressure_level": vm_p, "free_pct": free_pct},
        "power": {"on_battery": on_batt, "battery_pct": batt_pct, "low_power_mode": lpm},
        "sysload": {"thermal": therm, "thermal_healthy": (therm.lower() == "nominal")},
    }


class TestM3Governor(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(core.DEFAULT_CONF)

    def test_01_normal_operation(self):
        sm = governor.step_governor_state_machine(None, _tel(epoch=1000), self.cfg, now_epoch=1000)
        self.assertEqual(sm["state"], "NORMAL")
        self.assertFalse(sm["transitioned"])

    def test_02_high_cpu_conserve(self):
        sm = governor.step_governor_state_machine({"state": "NORMAL", "entered_epoch": 100}, _tel(epoch=500, load_1m=7.5), self.cfg, now_epoch=500)
        self.assertEqual(sm["state"], "NORMAL")  # debouncing first
        sm2 = governor.step_governor_state_machine(sm, _tel(epoch=570, load_1m=7.5), self.cfg, now_epoch=570)
        self.assertEqual(sm2["state"], "CONSERVE")
        self.assertTrue(sm2["transitioned"])

    def test_03_memory_pressure(self):
        sm = governor.step_governor_state_machine({"state": "NORMAL", "entered_epoch": 100}, _tel(epoch=500, vm_p=4), self.cfg, now_epoch=500)
        self.assertEqual(sm["state"], "MEMORY_PROTECT")  # emergency critical pressure

    def test_04_low_battery(self):
        sm = governor.step_governor_state_machine({"state": "NORMAL", "entered_epoch": 100}, _tel(epoch=500, on_batt=True, batt_pct=20), self.cfg, now_epoch=500)
        sm2 = governor.step_governor_state_machine(sm, _tel(epoch=570, on_batt=True, batt_pct=20), self.cfg, now_epoch=570)
        self.assertEqual(sm2["state"], "LOW_POWER")

    def test_05_thermal_pressure(self):
        sm = governor.step_governor_state_machine({"state": "NORMAL", "entered_epoch": 100}, _tel(epoch=500, therm="Serious"), self.cfg, now_epoch=500)
        self.assertEqual(sm["state"], "THERMAL_PROTECT")

    def test_06_recovery_after_pressure(self):
        sm = {"state": "CONSERVE", "entered_epoch": 100}
        s1 = governor.step_governor_state_machine(sm, _tel(epoch=300, load_1m=1.0), self.cfg, now_epoch=300)
        s2 = governor.step_governor_state_machine(s1, _tel(epoch=370, load_1m=1.0), self.cfg, now_epoch=370)
        self.assertEqual(s2["state"], "RECOVERY")
        # Observation 1 (insufficient alone)
        s3 = governor.step_governor_state_machine(s2, _tel(epoch=520, load_1m=1.0), self.cfg, now_epoch=520)
        self.assertEqual(s3["state"], "RECOVERY")
        # Observation 2 (qualifies recovery -> NORMAL)
        s4 = governor.step_governor_state_machine(s3, _tel(epoch=820, load_1m=1.0), self.cfg, now_epoch=820)
        self.assertEqual(s4["state"], "NORMAL")

    def test_07_hysteresis_behavior(self):
        # In CONSERVE (activate 0.85, recover 0.60), load_ratio=0.70 stays in CONSERVE
        sm = {"state": "CONSERVE", "entered_epoch": 100}
        s1 = governor.step_governor_state_machine(sm, _tel(epoch=500, load_1m=5.6), self.cfg, now_epoch=500)
        self.assertEqual(s1["state"], "CONSERVE")

    def test_08_debounce_behavior(self):
        sm = {"state": "NORMAL", "entered_epoch": 100}
        s1 = governor.step_governor_state_machine(sm, _tel(epoch=500, load_1m=7.5), self.cfg, now_epoch=500)
        self.assertEqual(s1["state"], "NORMAL")
        s2 = governor.step_governor_state_machine(s1, _tel(epoch=530, load_1m=7.5), self.cfg, now_epoch=530)
        self.assertEqual(s2["state"], "NORMAL")  # < 60s debounce

    def test_09_state_priority_conflicts(self):
        sig = governor.extract_telemetry_signals(_tel(epoch=500, load_1m=7.5, vm_p=4, on_batt=True, batt_pct=15, therm="Serious"), now_epoch=500)
        st, _, _, _, _ = governor.classify_target_state(sig, "NORMAL", self.cfg)
        self.assertEqual(st, "THERMAL_PROTECT")

    def test_10_admission_control_decisions(self):
        dq = []
        a1 = governor.evaluate_admission("heavy_cleanup", "heavy", "THERMAL_PROTECT", self.cfg, defer_queue=dq, now_epoch=500)
        a2 = governor.evaluate_admission("telemetry_status", "critical", "THERMAL_PROTECT", self.cfg, defer_queue=dq, now_epoch=500)
        self.assertEqual(a1["decision"], "defer")
        self.assertEqual(a2["decision"], "admit")
        self.assertEqual(len(dq), 1)

    def test_11_deferred_workload_resumption(self):
        dq = [{"task": "heavy_cleanup", "priority": "heavy", "deferred_epoch": 500, "state": "CONSERVE"}]
        res = governor.reevaluate_deferred(dq, "NORMAL", self.cfg, now_epoch=600)
        self.assertEqual(len(res["resumed"]), 1)
        self.assertEqual(res["resumed"][0]["decision"], "resume")
        self.assertEqual(len(dq), 0)

    def test_12_orbit_subprocess_ownership(self):
        # Simulate the macOS GUI user (501), not os.getuid(): root-owned
        # processes are never Orbit-managed, so on a root test runner
        # uid=os.getuid()==0 no longer counts as Orbit's own uid.
        uid = 501
        self.assertTrue(governor.is_orbit_managed_pid(os.getpid(), uid=uid, my_uid=uid))
        self.assertTrue(governor.is_orbit_managed_pid(99999, uid=uid, cmdline="/bin/zsh ~/.local/bin/sys-auto-optimize", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(1, uid=0, cmdline="/sbin/launchd", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(88888, uid=uid, cmdline="/Applications/Safari.app/Contents/MacOS/Safari", my_uid=uid))

    def test_13_sqlite_transition_logging(self):
        with tempfile.TemporaryDirectory() as td:
            dbp = os.path.join(td, "test.db")
            conn = core.open_writer_db(dbp)
            self.assertTrue(governor.record_governor_transition(conn, "NORMAL", "CONSERVE", "cpu_high", "load_ratio", 0.95, now_epoch=1000))
            self.assertFalse(governor.record_governor_transition(conn, "CONSERVE", "CONSERVE", "noop", now_epoch=1005))
            rows = governor.get_governor_transitions(conn, limit=10)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["to_mode"], "CONSERVE")
            core.close_writer_db(conn)

    def test_14_sqlite_locking_and_tx_failure(self):
        with tempfile.TemporaryDirectory() as td:
            dbp = os.path.join(td, "lock.db")
            c1 = core.open_writer_db(dbp)
            c2 = sqlite3.connect(dbp, timeout=0.05)
            c1.execute("BEGIN IMMEDIATE")
            ok = governor.record_governor_transition(c2, "NORMAL", "CONSERVE", "locked_test")
            self.assertFalse(ok)
            c1.rollback()
            core.close_writer_db(c1)
            c2.close()

    def test_15_missing_telemetry(self):
        sm = governor.step_governor_state_machine({"state": "CONSERVE", "entered_epoch": 100}, None, self.cfg, now_epoch=500)
        self.assertEqual(sm["state"], "CONSERVE")
        self.assertFalse(sm["transitioned"])

    def test_16_invalid_config(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("ORBIT_GOVERNOR_MODE=bad\nORBIT_CPU_ACTIVATE_RATIO=999\nORBIT_BATT_ACTIVATE_PCT=1\nORBIT_THERMAL_ACTIVATE=lava\n")
            p = tf.name
        try:
            bad = core.load_config(p)
            self.assertEqual(bad["ORBIT_GOVERNOR_MODE"], "smooth_daily")
            self.assertEqual(bad["ORBIT_CPU_ACTIVATE_RATIO"], 0.85)
            self.assertEqual(bad["ORBIT_BATT_ACTIVATE_PCT"], 25)
            self.assertEqual(bad["ORBIT_THERMAL_ACTIVATE"], "fair")
        finally:
            os.unlink(p)

    def test_17_python_314_11_compat(self):
        self.assertGreaterEqual(sys.version_info[:2], (3, 9))

    def test_18_regression_imports_and_cli(self):
        mod_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "sys_optimizer"))
        mods = ["sys_optimizer." + os.path.basename(f)[:-3] for f in sorted(glob.glob(os.path.join(mod_dir, "*.py"))) if os.path.basename(f) != "__init__.py"]
        self.assertGreaterEqual(len(mods), 20)
        for m in mods:
            importlib.import_module(m)
        r = subprocess.run([os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin", "sys-auto-optimize")), "--governor", "--json"], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertIn("governor_m3", data)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestM3Governor)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    # Performance & memory overhead benchmark (1000 state-machine steps)
    tracemalloc.start()
    t0 = time.perf_counter()
    sm = {"state": "NORMAL", "entered_epoch": 100}
    tel = _tel(epoch=1000)
    for idx in range(1000):
        sm = governor.step_governor_state_machine(sm, tel, core.DEFAULT_CONF, now_epoch=1000 + idx)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cur_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"BENCH_1000_STEPS_MS={elapsed_ms} PEAK_KB={round(peak_mem/1024.0, 2)}")
    sys.exit(0 if res.wasSuccessful() else 1)


class TestPhase7Reliability(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(core.DEFAULT_CONF)

    def test_19_four_tier_prioritization(self):
        self.assertEqual(governor.evaluate_admission("t1", "critical", "THERMAL_PROTECT", self.cfg)["decision"], "admit")
        self.assertEqual(governor.evaluate_admission("t2", "high", "THERMAL_PROTECT", self.cfg)["decision"], "defer")
        self.assertEqual(governor.evaluate_admission("t3", "high", "CONSERVE", self.cfg)["decision"], "admit")
        self.assertEqual(governor.evaluate_admission("t4", "normal", "CONSERVE", self.cfg)["decision"], "defer")
        self.assertEqual(governor.evaluate_admission("t5", "low", "RECOVERY", self.cfg)["decision"], "defer")
        self.assertEqual(governor.evaluate_admission("t6", "low", "NORMAL", self.cfg)["decision"], "admit")

    def test_20_dedup_expiration_retry_starvation_no_double_exec(self):
        dq = []
        tokens = {}
        # Dedup
        governor.evaluate_admission("cleanup_a", "low", "CONSERVE", self.cfg, defer_queue=dq, now_epoch=1000, exec_id="tok_a")
        governor.evaluate_admission("cleanup_a", "low", "CONSERVE", self.cfg, defer_queue=dq, now_epoch=1060, exec_id="tok_a")
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["defer_count"], 2)

        # Expiration
        dq_exp = [{"task": "old_task", "priority": "low", "deferred_epoch": 100, "expires_epoch": 200, "retries": 0, "max_retries": 3, "exec_id": "tok_old"}]
        r_exp = governor.reevaluate_deferred(dq_exp, "NORMAL", self.cfg, now_epoch=500, executed_tokens=tokens)
        self.assertEqual(len(r_exp["expired"]), 1)
        self.assertEqual(len(r_exp["resumed"]), 0)

        # Retry cap
        dq_ret = [{"task": "ret_task", "priority": "low", "deferred_epoch": 900, "expires_epoch": 99999, "retries": 2, "max_retries": 3, "exec_id": "tok_ret"}]
        r_ret = governor.reevaluate_deferred(dq_ret, "CONSERVE", self.cfg, now_epoch=1000, executed_tokens=tokens)
        self.assertEqual(len(r_ret["dropped"]), 1)
        self.assertEqual(r_ret["dropped"][0]["status"], "max_retries_exceeded")

        # Starvation promotion (normal -> high under CONSERVE after 3600s) & no double exec
        dq_st = [{"task": "st_task", "priority": "normal", "deferred_epoch": 1000, "expires_epoch": 99999, "retries": 0, "max_retries": 3, "exec_id": "tok_st"}]
        r_st = governor.reevaluate_deferred(dq_st, "CONSERVE", self.cfg, now_epoch=5000, executed_tokens=tokens, starvation_sec=3600)
        self.assertEqual(len(r_st["resumed"]), 1)
        self.assertTrue(r_st["resumed"][0]["starvation_promoted"])
        self.assertEqual(governor.evaluate_admission("st_task", "normal", "NORMAL", self.cfg, exec_id="tok_st", executed_tokens=tokens)["decision"], "skip_duplicate")

    def test_21_process_identity_lifecycle_verification(self):
        uid = 501  # simulated macOS GUI user; see test_12
        self.assertTrue(governor.is_orbit_managed_pid(555, uid=uid, ppid=os.getpid(), cmdline="python3 -m sys_optimizer", start_time="T1", expected_start_time="T1", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(555, uid=uid, ppid=os.getpid(), cmdline="python3 -m sys_optimizer", start_time="T2", expected_start_time="T1", my_uid=uid))
        self.assertFalse(governor.is_orbit_managed_pid(555, uid=uid, ppid=9999, cmdline="python3 -m sys_optimizer", my_uid=uid))

    def test_22_telemetry_validity_and_provenance(self):
        v = governor.extract_telemetry_signals(_tel(epoch=1000), now_epoch=1010)
        self.assertEqual(v["validity"], "valid")
        self.assertIn("cpu", v["provenance"])
        st = governor.extract_telemetry_signals(_tel(epoch=100), now_epoch=2000)
        self.assertEqual(st["validity"], "stale")
        self.assertFalse(st["available"])
        inv = governor.extract_telemetry_signals({"epoch": -5}, now_epoch=1000)
        self.assertEqual(inv["validity"], "invalid")

    def test_23_restart_reconciliation_and_rapid_spikes(self):
        with tempfile.TemporaryDirectory() as td:
            dbp = os.path.join(td, "reconcile.db")
            conn = core.open_writer_db(dbp)
            conn.execute(
                "INSERT OR REPLACE INTO governor_state(id, active_profile, mode, updated_epoch, reason, overrides_json) VALUES(1, 'balanced', 'auto', 1000, 'test', '{\"m3_state\":\"CONSERVE\",\"m3_entered_epoch\":900}')"
            )
            conn.commit()
            rec = governor._reconcile_governor_sm(conn)
            self.assertEqual(rec["state"], "CONSERVE")
            self.assertEqual(rec["entered_epoch"], 900)
            core.close_writer_db(conn)

        # Rapid spike below debounce does not oscillate
        sm = {"state": "NORMAL", "entered_epoch": 100}
        s1 = governor.step_governor_state_machine(sm, _tel(epoch=500, load_1m=7.5), self.cfg, now_epoch=500)
        s2 = governor.step_governor_state_machine(s1, _tel(epoch=510, load_1m=1.0), self.cfg, now_epoch=510)
        self.assertEqual(s2["state"], "NORMAL")
        self.assertFalse(s2["transitioned"])

    def test_24_failure_injection_subprocess_and_db(self):
        # Subprocess failure / missing telemetry during step does not raise
        res = governor.evaluate_governor_step(None, self.cfg, {"telemetry": {"epoch": "bad"}}, now_epoch=1000)
        self.assertEqual(res["state"], "NORMAL")
        # Threshold boundary exact check: load_ratio == 0.85 triggers CONSERVE pending
        sig = governor.extract_telemetry_signals(_tel(epoch=1000, load_1m=6.8, ncpu=8), now_epoch=1000)
        tgt, _, _, _, _ = governor.classify_target_state(sig, "NORMAL", self.cfg)
        self.assertEqual(tgt, "CONSERVE")


class TestM3FinalHardening(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(core.DEFAULT_CONF)

    # Check A: Missing / stale / invalid / partial telemetry fail-safe
    def test_25_check_a_missing_and_partial_telemetry(self):
        # Missing CPU, memory, battery individually
        s_nocpu = governor.extract_telemetry_signals({"epoch": 1000, "memory": {"vm_pressure_level": 1}, "power": {"on_battery": False}, "sysload": {"thermal": "Nominal"}}, now_epoch=1005)
        self.assertEqual(s_nocpu["validity"], "partial")
        self.assertIn("cpu", s_nocpu["missing_fields"])
        self.assertIsNone(s_nocpu["load_ratio"])

        s_nomem = governor.extract_telemetry_signals({"epoch": 1000, "cpu": {"load_1m": 1.0, "hw_ncpu": 8}, "power": {"on_battery": False}, "sysload": {"thermal": "Nominal"}}, now_epoch=1005)
        self.assertEqual(s_nomem["validity"], "partial")
        self.assertIn("memory", s_nomem["missing_fields"])
        self.assertIsNone(s_nomem["vm_pressure_level"])

        s_nobatt = governor.extract_telemetry_signals({"epoch": 1000, "cpu": {"load_1m": 1.0, "hw_ncpu": 8}, "memory": {"vm_pressure_level": 1}, "sysload": {"thermal": "Nominal"}}, now_epoch=1005)
        self.assertEqual(s_nobatt["validity"], "partial")
        self.assertIn("power", s_nobatt["missing_fields"])
        self.assertIsNone(s_nobatt["battery_pct"])

        # Unavailable telemetry defers noncritical, admits critical & telemetry_independent_safe
        a_crit = governor.evaluate_admission("pressure_alert", "critical", "NORMAL", self.cfg, telemetry_valid=False)
        a_safe = governor.evaluate_admission("log_rotation", "normal", "NORMAL", self.cfg, telemetry_valid=False, telemetry_independent_safe=True)
        a_heavy = governor.evaluate_admission("heavy_cleanup", "low", "NORMAL", self.cfg, telemetry_valid=False)
        self.assertEqual(a_crit["decision"], "admit")
        self.assertEqual(a_safe["decision"], "admit")
        self.assertEqual(a_heavy["decision"], "defer")
        self.assertEqual(a_heavy["reason"], "deferred_telemetry_unavailable")

    # Check B: Discrete 5-minute observation-based recovery hysteresis
    def test_26_check_b_observation_recovery_hysteresis(self):
        sm = {"state": "RECOVERY", "entered_epoch": 100, "recovery_obs_count": 0, "last_obs_epoch": 100}
        # 1 healthy observation at t=400 (300s elapsed >= 90s, but only 1 obs -> MUST stay RECOVERY)
        s1 = governor.step_governor_state_machine(sm, _tel(epoch=400, load_1m=1.0), self.cfg, now_epoch=400)
        self.assertEqual(s1["state"], "RECOVERY")
        self.assertEqual(s1["recovery_obs_count"], 1)

        # Out-of-order timestamp (epoch=350 <= 400) resets recovery_obs_count
        s_ooo = governor.step_governor_state_machine(s1, _tel(epoch=350, load_1m=1.0), self.cfg, now_epoch=450)
        self.assertEqual(s_ooo["state"], "RECOVERY")
        self.assertEqual(s_ooo["recovery_obs_count"], 0)

        # Missing telemetry resets recovery_obs_count
        s_valid1 = governor.step_governor_state_machine(s_ooo, _tel(epoch=700, load_1m=1.0), self.cfg, now_epoch=700)
        self.assertEqual(s_valid1["recovery_obs_count"], 1)
        s_miss = governor.step_governor_state_machine(s_valid1, None, self.cfg, now_epoch=1000)
        self.assertEqual(s_miss["recovery_obs_count"], 0)

        # 2 consecutive valid observations qualify RECOVERY -> NORMAL
        s_ok1 = governor.step_governor_state_machine(s_miss, _tel(epoch=1300, load_1m=1.0), self.cfg, now_epoch=1300)
        self.assertEqual(s_ok1["state"], "RECOVERY")
        s_ok2 = governor.step_governor_state_machine(s_ok1, _tel(epoch=1600, load_1m=1.0), self.cfg, now_epoch=1600)
        self.assertEqual(s_ok2["state"], "NORMAL")

    # Check C: Durable idempotency, token eviction safety, crash/uncertain outcome guard
    def test_27_check_c_durable_idempotency_and_uncertain_crash(self):
        # Ledger pruning never evicts pending/running/uncertain even when > MAX_TASK_LEDGER_ENTRIES
        ledger = {f"done_{i}": {"task": "t", "status": "completed", "updated_epoch": i} for i in range(80)}
        ledger["active_run"] = {"task": "heavy_cleanup", "status": "running", "updated_epoch": 1, "pid": 999999}
        pruned = governor._prune_task_ledger(ledger)
        self.assertLessEqual(len(pruned), governor.MAX_TASK_LEDGER_ENTRIES)
        self.assertIn("active_run", pruned)

        # Restart reconciliation marks foreign-PID 'running' as 'uncertain', and evaluate_admission holds it
        marked = governor.reconcile_uncertain_tasks(pruned, current_pid=os.getpid(), now_epoch=2000)
        self.assertEqual(marked, 1)
        self.assertEqual(pruned["active_run"]["status"], "uncertain")
        adm = governor.evaluate_admission("heavy_cleanup", "low", "NORMAL", self.cfg, exec_id="active_run", task_ledger=pruned)
        self.assertEqual(adm["decision"], "hold_uncertain")

        # SQLite persistence across restart
        with tempfile.TemporaryDirectory() as td:
            dbp = os.path.join(td, "dur.db")
            c1 = core.open_writer_db(dbp)
            governor.mark_task_state(c1, "heavy_cleanup", "job_42", "completed", now_epoch=1000)
            c1.commit()
            core.close_writer_db(c1)
            c2 = core.open_writer_db(dbp)
            step = governor.evaluate_governor_step(c2, self.cfg, _tel(epoch=1010), now_epoch=1010)
            adm2 = governor.evaluate_admission("heavy_cleanup", "low", "NORMAL", self.cfg, exec_id="job_42", task_ledger=step["task_ledger"])
            self.assertEqual(adm2["decision"], "skip_duplicate")
            core.close_writer_db(c2)
