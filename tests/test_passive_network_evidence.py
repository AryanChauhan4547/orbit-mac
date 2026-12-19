"""No network access, live sockets, interface inspection or user history in these tests."""
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from sys_optimizer import cli, core, dashboard, network as n
from orbit_ui import server

IFCONFIG = "en0: flags=8863<UP,RUNNING> mtu 1500\n\tstatus: active"
ROUTE = "route to: default\ninterface: en0\ngateway: 192.0.2.1"
IFACE = "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll"
HDR = "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat process:pid"
TCP = "tcp4 0 0 192.0.2.2.1 192.0.2.3.2 ESTABLISHED 21 34 100 100 Fixture:77"
UDP = "udp4 0 0 192.0.2.2.1 *.* 4 0 100 100 Fixture:77"


class PassiveNetworkEvidence(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=str(Path(d.name)/"synthetic.db")
        self.db=core.open_writer_db(self.path)
        self.addCleanup(self.db.close)
        self.t=1_900_000_000

    def intel(self, *, row=None, route=ROUTE, tcp=(1,"","denied"),udp=(1,"","denied"), now=None):
        # Every single command, including the nominal route/ifconfig probes, is synthetic.
        vals={("ifconfig",):(0,IFCONFIG,""), ("route","-n","get","default"):(0,route,""),
              ("netstat","-anv","-p","tcp"):tcp, ("netstat","-anv","-p","udp"):udp}
        if row is not None: vals["netstat","-ibn"]=(0,IFACE+"\n"+row,"")
        def fake(args,*a,**kw):
            return vals.get(tuple(args),(1,"","unavailable in fixture"))
        with mock.patch.object(n,"run_cmd",side_effect=fake), mock.patch.object(n.time,"time",return_value=now or self.t):
            return n.collect_network_intelligence(self.db)

    def prior(self,rx=100,tx=200,dt=10,source=n.COUNTER_SOURCE):
        self.db.execute("INSERT INTO network_samples(epoch,iface,rx_bytes,tx_bytes,quality_source) VALUES(?,'en0',?,?,?)",
                        (self.t-dt,rx,tx,source)); self.db.commit()

    def record(self, intel=None, t=None):
        with (mock.patch.object(n,"run_cmd",side_effect=AssertionError("OS probes not allowed")),
              mock.patch.object(n,"_parse_ifconfig",return_value={"en0":{}}),
              mock.patch.object(n,"detect_vpn_state",return_value={"vpn_active":0}),
              mock.patch.object(n,"measure_dns_latency",return_value={"ok":True,"status":"ok","latency_ms":6.0}),
              mock.patch.object(n,"measure_gateway_rtt",return_value={"rtt_ms":2.4})):
            return n.record_network_sample_v4(self.db,live_net=intel,now_epoch=t or self.t)

    @staticmethod
    def line(rx,tx,rxerr=0,txerr=0):
        return f"en0 1500 <Link#4> aa:aa:aa:aa:aa:aa 10 {rxerr} {rx} 11 {txerr} {tx} 0"

    def test_prior_plus_denied_current_is_not_idle_or_zero_errors(self):
        self.prior(); r=self.intel()
        self.assertIsNone(r["interfaces"][0]["rx_bytes"]);self.assertIsNone(r["total_interface_errors"])
        self.assertEqual(r["interfaces"][0]["rx_human"],"unavailable")
        self.assertFalse(r["throughput_delta"]["available"]);self.assertNotIn("rx_rate_bps",r["throughput_delta"])
        self.assertEqual(r["throughput_delta"]["reason"],"current_counters_unavailable")
        self.assertIsNone(r["flows"]["total_established"]);self.assertIsNone(r["flows"]["external_flow_count"])
        out=StringIO()
        with redirect_stdout(out): cli._print_section_text("network", {"network":r}, {})
        self.assertIn("errs=unavailable",out.getvalue())

    def test_observed_idle_and_active_both_survive(self):
        self.prior()
        idle=self.intel(row=self.line(100,200))
        self.assertEqual(idle["throughput_delta"]["rx_bytes_per_second"],0)
        self.assertEqual(idle["total_interface_errors"],0)
        r=self.intel(row=self.line(150,220,2,0))["throughput_delta"]
        self.assertTrue(r["available"]);self.assertEqual((r["rx_rate_bps"],r["tx_rate_bps"]),(5.0,2.0))
        self.assertEqual(r["rate_unit"],"bytes/second")

    def test_one_byte_over_two_cycles_is_not_reported_as_idle(self):
        self.prior(rx=0,tx=0,dt=n.MAX_COUNTER_INTERVAL_SEC)
        r=self.intel(row=self.line(1,0))
        rate=r["throughput_delta"]
        self.assertEqual(rate["rx_delta_bytes"],1)
        self.assertAlmostEqual(rate["rx_bytes_per_second"],1/n.MAX_COUNTER_INTERVAL_SEC)
        self.assertEqual(rate["tx_rate_bps"],0.0)
        self.record(r)
        graph=server.query_history_data(self.path,range_key="all")["graphs"]
        self.assertEqual(graph["network_rx_bytes_per_sec"]["latest"],rate["rx_rate_bps"])
        self.assertEqual(graph["network_tx_bytes_per_sec"]["latest"],0.0)

    def test_partial_malformed_negative_overflow_and_missing_route(self):
        self.prior()
        for val in ("-","garbage",-2,2**63, "9"*5100):
            with self.subTest(val=str(val)[:8]):
                r=self.intel(row=self.line(val,0,"?",0))
                self.assertIsNone(r["interfaces"][0]["rx_bytes"]);self.assertEqual(r["interfaces"][0]["tx_bytes"],0)
                self.assertIsNone(r["total_interface_errors"]);self.assertFalse(r["throughput_delta"]["available"])
        self.assertIsNone(self.intel(row="en0 1500 <Link#4> aa:aa:aa:aa:aa:aa 10 2 10 1 5 0")["interfaces"][0]["rx_bytes"])
        r=self.intel(row=self.line(110,220),route="")
        self.assertIsNone(r["primary_interface"]);self.assertEqual(r["throughput_delta"]["reason"],"default_route_unavailable")

    def test_no_baseline_stale_source_time_reset(self):
        self.assertEqual(self.intel(row=self.line(110,220))["throughput_delta"]["reason"],"no_prior_sample")
        self.prior(dt=n.MAX_COUNTER_INTERVAL_SEC+1)
        self.assertEqual(self.intel(row=self.line(110,220))["throughput_delta"]["reason"],"prior_stale")
        self.prior(source="passive_v4")
        self.assertEqual(self.intel(row=self.line(110,220))["throughput_delta"]["reason"],"prior_unverified")
        self.prior(dt=2)
        d=self.intel(row=self.line(99,220))["throughput_delta"];self.assertEqual(d["reason"],"counter_reset")
        for now in (self.t-2,self.t-3):
            self.assertEqual(self.intel(row=self.line(110,220),now=now)["throughput_delta"]["reason"],"invalid_interval")

    def test_empty_or_malformed_socket_probe_vs_observed_empty(self):
        for text in ("", "permission denied", HDR+"\n"+TCP+"\ntcp4 malformed"):
            r=self.intel(tcp=(0,text,""),udp=(0,HDR,""))["flows"]
            self.assertIsNone(r["tcp_total"]);self.assertIsNone(r["external_flow_count"]);self.assertIsNone(r["total_established"])
            self.assertEqual(r["udp_total"],0)
        r=self.intel(tcp=(0,HDR,""),udp=(0,HDR,""))["flows"]
        self.assertTrue(r["available"]);self.assertEqual((r["tcp_total"],r["total_established"],r["external_flow_count"]),(0,0,0))

    def test_measured_sockets_partial_protocol_and_byte_column_availability(self):
        r=self.intel(tcp=(0,HDR+"\n"+TCP,""))["flows"]
        self.assertTrue(r["tcp_available"]);self.assertFalse(r["udp_available"])
        self.assertEqual(r["total_established"],1);self.assertIsNone(r["external_flow_count"])
        r=self.intel(tcp=(0,HDR+"\n"+TCP,""),udp=(0,HDR+"\n"+UDP,""))["flows"]
        self.assertEqual((r["tcp_total"],r["udp_total"],r["external_flow_count"]),(1,1,1))
        self.assertEqual((r["top_flows"][0]["rx_bytes"],r["top_flows"][0]["tx_bytes"]),(21,34))
        r=self.intel(tcp=(0,HDR.replace(" rxbytes txbytes","")+"\n"+TCP.replace(" 21 34",""),""))["flows"]
        self.assertEqual(r["tcp_total"],1);self.assertIsNone(r["top_flows"][0]["rx_bytes"])

    def test_counter_provenance_null_flows_and_separate_probe_storage(self):
        self.prior(source="passive_v4")
        self.assertTrue(self.record(self.intel(row=self.line(0,0,"-","-")))["counter_history_saved"])
        raw=self.db.execute("SELECT * FROM network_samples ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual((raw["rx_bytes"],raw["tx_bytes"],raw["quality_source"]),(0,0,n.COUNTER_SOURCE))
        for col in ("rx_errs","tx_errs","active_flows"):self.assertIsNone(raw[col])
        p=self.record(self.intel(),t=self.t+1);self.assertTrue(p["ok"]);self.assertFalse(p["counter_history_saved"])
        with sqlite3.connect(self.path) as check:
            self.assertEqual(check.execute("SELECT count(*) FROM network_samples").fetchone()[0],2)
            self.assertEqual(check.execute("SELECT quality_source FROM network_samples ORDER BY id LIMIT 1").fetchone()[0],"passive_v4")
        with mock.patch.object(server.time,"time",return_value=self.t+2):
            ui=server.query_db_summary(self.path)["latest_network_sample"]
        self.assertEqual(ui["sample_kind"],"partial_probe");self.assertEqual(ui["dns_latency_ms"],6.0)
        self.assertNotIn("rx_bytes",ui);self.assertIsNone(ui["active_flows"])
        with mock.patch.object(server.time,"time",return_value=self.t+86402):
            self.assertEqual(server.query_db_summary(self.path)["latest_network_sample"]["epoch"],self.t)

    def test_persistence_does_not_guess_en0_and_measured_established_count_reaches_row(self):
        r=self.record(self.intel(row=self.line(300,200),route="",tcp=(0,HDR,"")))
        self.assertIsNone(r["iface"]);self.assertEqual(r["counter_status"],"default_route_unavailable")
        self.assertEqual(self.db.execute("SELECT count(*) FROM network_samples").fetchone()[0],0)
        x=self.record(self.intel(row=self.line(300,200),tcp=(0,HDR+"\n"+TCP,"")))
        self.assertEqual(x["active_flows"],1)
        self.assertEqual(self.db.execute("SELECT active_flows FROM network_samples").fetchone()[0],1)

    def test_ignored_or_altered_storage_does_not_claim_measured_history(self):
        for cmd in ("SELECT RAISE(IGNORE)", "UPDATE network_samples SET rx_bytes=0 WHERE id=NEW.id"):
            kind = "BEFORE" if "RAISE" in cmd else "AFTER"
            self.db.execute(f"CREATE TRIGGER fail_store {kind} INSERT ON network_samples BEGIN {cmd}; END")
            res=self.record(self.intel(row=self.line(100,200)))
            self.assertFalse(res["ok"])
            self.assertEqual(self.db.execute("SELECT count(*) FROM network_samples").fetchone()[0],0)
            self.db.execute("DROP TRIGGER fail_store")
            self.db.commit()

    def test_graph_never_mixes_interfaces_or_legacy_zeros(self):
        rows=[{"epoch":i,"iface":iface,"quality_source":source,"rx_bytes":rx,"tx_bytes":5}
              for i,(iface,source,rx) in enumerate([
              ("en0","passive_v4",0),("en0",n.COUNTER_SOURCE,50),("en1",n.COUNTER_SOURCE,90),
              ("en1",n.COUNTER_SOURCE,93),("en1",n.COUNTER_SOURCE,2),("en1",n.COUNTER_SOURCE,2)])]
        g=dashboard.build_history_graphs({"network":rows})
        self.assertEqual(g["network_rx_bytes_per_sec"]["points"],[[3,3.0],[5,0.0]])
        self.assertEqual(g["network_tx_bytes_per_sec"]["points"],[[3,0.0],[5,0.0]])


if __name__=="__main__": unittest.main()
