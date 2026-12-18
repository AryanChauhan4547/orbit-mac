import json, os, shutil, socket, sqlite3, sys, tempfile, unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import core, network


class TestM4Network(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_m4_")
        self.dbp = os.path.join(self.td, "h.db")
        self.conn = core.open_writer_db(self.dbp)

    def tearDown(self):
        core.close_writer_db(self.conn)
        shutil.rmtree(self.td, ignore_errors=True)

    def test_01_dns_latency_success_timeout_nxdomain_invalid(self):
        with mock.patch("socket.getaddrinfo", return_value=[]):
            r = network.measure_dns_latency("example.com", 2.0)
            self.assertTrue(r["ok"])
            self.assertIsNotNone(r["latency_ms"])
        with mock.patch("socket.getaddrinfo", side_effect=socket.timeout("timed out")):
            r_to = network.measure_dns_latency("example.com", 1.0)
            self.assertFalse(r_to["ok"])
            self.assertEqual(r_to["status"], "timeout")
            self.assertIsNone(r_to["latency_ms"])
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(8, "nodename nor servname")):
            r_nx = network.measure_dns_latency("bad.invalid", 1.0)
            self.assertEqual(r_nx["status"], "nxdomain")
            self.assertIsNone(r_nx["latency_ms"])
        r_inv = network.measure_dns_latency("invalid_host_no_dot", 1.0)
        self.assertEqual(r_inv["status"], "invalid_config")

    def test_02_gateway_rtt_success_and_blocked(self):
        with mock.patch.object(network, "run_cmd", return_value=(0, "64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=2.45 ms", "")):
            g1 = network.measure_gateway_rtt("192.168.1.1", 2.0)
            self.assertTrue(g1["reachable"])
            self.assertEqual(g1["rtt_ms"], 2.45)
        with mock.patch.object(network, "run_cmd", return_value=(2, "", "Request timeout")):
            g2 = network.measure_gateway_rtt("192.168.1.1", 2.0)
            self.assertFalse(g2["reachable"])
            self.assertIsNone(g2["rtt_ms"])
        g3 = network.measure_gateway_rtt(None, 2.0)
        self.assertEqual(g3["status"], "gateway_unavailable")

    def test_03_link_speed_and_vpn_detection(self):
        ifcfg = {
            "en0": {"media": "autoselect (1000baseT <full-duplex>)", "flags": ["UP", "RUNNING"], "inet4": ["192.168.1.5"]},
            "utun4": {"flags": ["UP", "RUNNING", "POINTOPOINT"], "inet4": ["10.8.0.2"]},
        }
        self.assertEqual(network.extract_link_speed_mbps(ifcfg, "en0"), 1000.0)
        self.assertIsNone(network.extract_link_speed_mbps({"en1": {}}, "en1"))

        v_on = network.detect_vpn_state(ifcfg, scutil_nc_output='* (Connected) ... VPN "Work"')
        self.assertEqual(v_on["vpn_active"], 1)
        v_off = network.detect_vpn_state({"en0": ifcfg["en0"]}, scutil_nc_output='* (Disconnected) ... VPN "Work"')
        self.assertEqual(v_off["vpn_active"], 0)
        v_ambig = network.detect_vpn_state(ifcfg, scutil_nc_output="")
        self.assertIsNone(v_ambig["vpn_active"])

    def test_04_network_quality_gates_and_parsing(self):
        # Requires confirmation
        r_nc = network.run_network_quality_on_demand(confirm=False, governor_state="NORMAL")
        self.assertFalse(r_nc["ok"])
        self.assertTrue(r_nc.get("confirmation_required"))
        # Deferred by M3 governor under THERMAL_PROTECT
        r_def = network.run_network_quality_on_demand(confirm=True, governor_state="THERMAL_PROTECT")
        self.assertFalse(r_def["ok"])
        self.assertTrue(r_def.get("deferred"))
        # Missing binary
        r_nobin = network.run_network_quality_on_demand(confirm=True, governor_state="NORMAL", nq_bin="/nonexistent/nq")
        self.assertFalse(r_nobin["ok"])
        # Successful parse + benchmark_runs persistence.
        # run_cmd is mocked (never executed), so any existing executable
        # stands in for the macOS-only /usr/bin/networkQuality; without
        # this the test only passed on macOS and failed on Linux runners
        # at the binary-presence gate before reaching the mocked parse.
        sample_json = json.dumps({"dl_throughput": 250_000_000, "ul_throughput": 50_000_000, "responsiveness": 920, "base_rtt": 14.2})
        with mock.patch.object(network, "run_cmd", return_value=(0, sample_json, "")):
            r_ok = network.run_network_quality_on_demand(confirm=True, governor_state="NORMAL", rw_conn=self.conn, cfg=core.DEFAULT_CONF, nq_bin=sys.executable)
            self.assertTrue(r_ok["ok"])
            self.assertEqual(r_ok["download_mbps"], 250.0)
            self.assertEqual(r_ok["upload_mbps"], 50.0)
            self.assertEqual(r_ok["responsiveness_rpm"], 920)
            cnt = self.conn.execute("SELECT COUNT(*) FROM benchmark_runs WHERE suite='network_quality'").fetchone()[0]
            self.assertEqual(cnt, 1)

    def test_05_sqlite_v4_sample_dedup_and_retention(self):
        old_ep = 1_000_000_000
        now_ep = 2_000_000_000
        self.conn.execute(
            "INSERT INTO network_samples(epoch, iface, rx_bytes, tx_bytes, rx_errs, tx_errs, active_flows) VALUES(?, 'en0', 10, 20, 0, 0, 1)",
            (old_ep,),
        )
        self.conn.commit()
        fake_intel = {
            "primary_interface": "en0",
            "default_route": {"gateway": "192.168.1.1"},
            "interfaces": [{"iface": "en0", "rx_bytes": 1000, "tx_bytes": 500, "rx_errors": 0, "tx_errors": 0}],
            "flows": {"total_established": 4},
            "nwi": {},
            "primary_summary": {},
        }
        with mock.patch.object(network, "measure_dns_latency", return_value={"latency_ms": 12.5}), \
             mock.patch.object(network, "measure_gateway_rtt", return_value={"rtt_ms": 2.1}), \
             mock.patch.object(network, "_parse_ifconfig", return_value={"en0": {"media": "1000baseT"}}), \
             mock.patch.object(network, "detect_vpn_state", return_value={"vpn_active": 0}):
            res = network.record_network_sample_v4(self.conn, cfg=core.DEFAULT_CONF, live_net=fake_intel, now_epoch=now_ep)
            self.assertTrue(res["ok"])
            self.assertEqual(res["retention_deleted"], 1)
            # Duplicate epoch+iface guarded
            res_dup = network.record_network_sample_v4(self.conn, cfg=core.DEFAULT_CONF, live_net=fake_intel, now_epoch=now_ep)
            self.assertEqual(res_dup.get("skipped"), "duplicate_epoch_iface")

    def test_06_network_profiles(self):
        r = network.set_network_profile(self.conn, "low-data")
        self.assertTrue(r["ok"])
        self.assertEqual(r["profile"], "low_data")
        self.assertEqual(network.get_network_profile(self.conn)["name"], "low_data")
        bad = network.set_network_profile(self.conn, "bogus")
        self.assertFalse(bad["ok"])
