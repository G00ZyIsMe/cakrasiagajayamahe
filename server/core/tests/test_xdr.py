from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
import unittest

os.environ["DATA_DIR"] = tmpdir(prefix="cakra-xdr-test-")
os.environ["GARUDA_SIGMA_DIR"] = os.path.abspath(os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "rules", "sigma"))
os.environ.pop("GARUDA_LDAP_URL", None)
os.environ.pop("GARUDA_LDAP_BIND_DN", None)
os.environ.pop("GARUDA_LDAP_BASE_DN", None)
os.environ.pop("GARUDA_MISP_URL", None)
os.environ.pop("GARUDA_MISP_KEY", None)

from server.core import detect, edr, events, identity, misp, netparse, siem, sigma, vulnmgmt


def setUpModule():
    _boot()


def _boot():
    events.init_db()
    siem.init_db()
    edr.init_db()
    sigma.init_db()
    identity.init_db()
    misp.init_db()
    vulnmgmt.init_db()


class TestMitre(unittest.TestCase):
    def test_every_rule_has_mitre(self):
        matrix = detect.mitre_matrix()
        self.assertEqual(matrix["coverage"]["rules"], len(detect.RULES))
        for rule in matrix["rules"]:
            self.assertTrue(rule["mitre"], rule["rule_id"])
        self.assertGreaterEqual(matrix["coverage"]["tactics_covered"], 8)
        self.assertGreaterEqual(matrix["coverage"]["techniques_covered"], 12)

    def test_detection_carries_mitre(self):
        now = time.time()
        evs = [{"type": "auth", "src_ip": "198.51.100.9", "user": "root",
                "action": "fail", "ts": now - i} for i in range(9)]
        dets = detect.evaluate(evs, now=now)
        brute = [d for d in dets if d["rule_id"] == "AUTH-BRUTE-001"]
        self.assertTrue(brute)
        self.assertEqual(brute[0]["mitre"][0]["technique_id"], "T1110")


class TestNetworkRules(unittest.TestCase):
    def test_dns_beacon(self):
        now = time.time()
        evs = [{"type": "dns", "src_ip": "10.0.0.5", "qname": "beacon-test.example",
                "qtype": "A", "ts": now - 300 + i * 30} for i in range(10)]
        dets = [d for d in detect.evaluate(evs, now=now) if d["rule_id"] == "NET-DNS-C2-001"]
        self.assertEqual(len(dets), 1)
        self.assertEqual(dets[0]["evidence"]["kind"], "beacon")
        self.assertEqual(dets[0]["mitre"][0]["technique_id"], "T1071.004")

    def test_dns_tunnel_long_label(self):
        now = time.time()
        qname = "a" * 60 + ".evil.example"
        evs = [{"type": "dns", "src_ip": "10.0.0.6", "qname": qname, "qtype": "TXT", "ts": now}]
        dets = [d for d in detect.evaluate(evs, now=now) if d["rule_id"] == "NET-DNS-C2-001"]
        self.assertEqual(len(dets), 1)
        self.assertEqual(dets[0]["evidence"]["kind"], "tunnel")

    def test_dns_benign(self):
        now = time.time()
        evs = [{"type": "dns", "src_ip": "10.0.0.7", "qname": "www.google.com",
                "qtype": "A", "ts": now - i} for i in range(5)]
        self.assertFalse([d for d in detect.evaluate(evs, now=now)
                          if d["rule_id"] == "NET-DNS-C2-001"])

    def test_smb_lateral(self):
        now = time.time()
        evs = [{"type": "network", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.%d" % i,
                "dst_port": 445, "share": "ADMIN$", "ts": now} for i in range(2, 12)]
        dets = [d for d in detect.evaluate(evs, now=now) if d["rule_id"] == "NET-LATERAL-001"]
        self.assertEqual(len(dets), 1)
        self.assertEqual(dets[0]["severity"], "high")
        self.assertEqual(dets[0]["mitre"][0]["technique_id"], "T1021.002")

    def test_smb_single_host_benign(self):
        now = time.time()
        evs = [{"type": "network", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9",
                "dst_port": 445, "ts": now} for _ in range(3)]
        self.assertFalse([d for d in detect.evaluate(evs, now=now)
                          if d["rule_id"] == "NET-LATERAL-001"])

    def test_exfil(self):
        now = time.time()
        evs = [{"type": "network", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.10",
                "dst_port": 443, "bytes_out": 30 * 1024 * 1024, "ts": now},
               {"type": "network", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.10",
                "dst_port": 443, "bytes_out": 30 * 1024 * 1024, "ts": now + 1}]
        dets = [d for d in detect.evaluate(evs, now=now + 2) if d["rule_id"] == "NET-EXFIL-001"]
        self.assertEqual(len(dets), 1)
        self.assertEqual(dets[0]["mitre"][0]["technique_id"], "T1041")

    def test_exfil_internal_benign(self):
        now = time.time()
        evs = [{"type": "network", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.20",
                "dst_port": 445, "bytes_out": 90 * 1024 * 1024, "ts": now}]
        self.assertFalse([d for d in detect.evaluate(evs, now=now)
                          if d["rule_id"] == "NET-EXFIL-001"])

    def test_ioc_match(self):
        now = time.time()
        allow = detect.Allow({"bad_ips": ["203.0.113.66"],
                              "bad_domains": ["evil.example"]})
        evs = [{"type": "network", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.66",
                "ts": now},
               {"type": "dns", "src_ip": "10.0.0.5", "qname": "c2.evil.example", "ts": now}]
        dets = [d for d in detect.evaluate(evs, allow, now=now)
                if d["rule_id"] == "IOC-MATCH-001"]
        self.assertEqual(len(dets), 2)


class TestNetparse(unittest.TestCase):
    def test_zeek_conn(self):
        text = ("#separator \\x09\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
                "duration\torig_bytes\tresp_bytes\tconn_state\n"
                "1700000000.0\tC1\t10.0.0.5\t1234\t10.0.0.9\t445\ttcp\tsmb\t1.0\t120\t240\tSF\n")
        out = netparse.parse(text, filename="conn.log")
        self.assertEqual(out["format"], "zeek")
        self.assertEqual(len(out["events"]), 1)
        ev = out["events"][0]
        self.assertEqual(ev["dst_port"], 445)
        self.assertEqual(ev["bytes_out"], 120)

    def test_zeek_dns(self):
        text = ("#separator \\x09\n"
                "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
                "trans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\n"
                "1700000000.0\tD1\t10.0.0.5\t5353\t8.8.8.8\t53\tudp\t1234\t0.02\t"
                "abc.evil.example\t1\tC_INET\t16\tTXT\t0\tNOERROR\n")
        out = netparse.parse(text, filename="dns.log")
        self.assertEqual(len(out["events"]), 1)
        self.assertEqual(out["events"][0]["qname"], "abc.evil.example")
        self.assertEqual(out["events"][0]["qtype"], "TXT")

    def test_suricata(self):
        text = (
            '{"timestamp":"2026-11-07T10:00:00.000000+0000","event_type":"dns",'
            '"src_ip":"10.0.0.5","dest_ip":"8.8.8.8","dns":{"type":"query",'
            '"rrname":"x.evil.example","rrtype":"TXT"}}\n'
            '{"timestamp":"2026-11-07T10:00:01.000000+0000","event_type":"flow",'
            '"src_ip":"10.0.0.5","dest_ip":"203.0.113.9","dest_port":443,"proto":"TCP",'
            '"flow":{"bytes_toserver":10485760,"bytes_toclient":1000,"state":"established"}}\n'
        )
        out = netparse.parse(text, filename="eve.json")
        self.assertEqual(out["format"], "suricata")
        self.assertEqual(len(out["events"]), 2)
        flow = [e for e in out["events"] if e["type"] == "network"][0]
        self.assertEqual(flow["bytes_out"], 10485760)


class TestSigma(unittest.TestCase):
    def test_rule_loaded_and_matches(self):
        st = sigma.state()
        self.assertGreaterEqual(st["count"], 3)
        now = time.time()
        window = [
            {"type": "dns", "src_ip": "10.0.0.5", "qname": "a" * 50 + ".evil.example",
             "ts": now},
            {"type": "http", "src_ip": "10.0.0.6", "query": "1 union select password",
             "status": "200", "ts": now},
            {"type": "http", "src_ip": "10.0.0.7", "query": "1 union select password",
             "status": "404", "ts": now},
        ]
        dets = sigma.evaluate(window, detect.Allow(), now=now)
        ids = {d["rule_id"] for d in dets}
        self.assertIn("SIGMA-dns-long-label-yml", ids)
        self.assertIn("SIGMA-web-union-select-yml", ids)
        self.assertEqual(len([d for d in dets if d["rule_id"] == "SIGMA-web-union-select-yml"]), 1)
        self.assertTrue(all(d["mitre"] for d in dets))

    def test_toggle(self):
        name = "ssh-authorized-keys.yml"
        sigma.set_enabled(name, False)
        self.assertEqual(sigma.state()["enabled"], sigma.state()["count"] - 1)
        sigma.set_enabled(name, True)


class TestIdentity(unittest.TestCase):
    def test_dry_run_override(self):
        st = identity.status()
        self.assertTrue(st["dry_run"])
        out = identity.set_disabled("alice", True)
        self.assertEqual(out["mode"], "dry-run")
        self.assertTrue(identity.lookup("alice")["disabled"])
        identity.set_disabled("alice", False)
        self.assertFalse(identity.lookup("alice")["disabled"])


class TestMisp(unittest.TestCase):
    def test_stix_roundtrip_and_feed(self):
        misp.add_ioc("ip", "203.0.113.77", source="test")
        misp.add_ioc("domain", "evil.example", source="test")
        bundle = misp.export_stix()
        self.assertEqual(len(bundle["objects"]), 2)
        out = misp.import_stix(bundle)
        self.assertEqual(out["imported"], 2)
        cfg = siem.allow_config()
        self.assertIn("203.0.113.77", cfg["bad_ips"])
        self.assertIn("evil.example", cfg["bad_domains"])


class TestVuln(unittest.TestCase):
    def test_match_known_package(self):
        st = vulnmgmt.state()
        self.assertGreaterEqual(st["entries"], 6)
        findings = vulnmgmt.match_packages([{"name": "openssh-server", "version": "8.9"}])
        self.assertTrue(any(f["cve"] == "CVE-2023-38408" for f in findings))

    def test_fixed_version_clean(self):
        findings = vulnmgmt.match_packages([{"name": "openssh-server", "version": "9.1"}])
        self.assertFalse(any(f["cve"] == "CVE-2023-38408" for f in findings))


class TestActiveResponseValidation(unittest.TestCase):
    def test_kill_pid_guard(self):
        with self.assertRaises(ValueError):
            edr._validate_target("kill_process", "1")
        edr._validate_target("kill_process", "4242")
        edr._validate_target("kill_process", "nginx")

    def test_quarantine_guard(self):
        with self.assertRaises(ValueError):
            edr._validate_target("quarantine_file", "/etc/passwd")
        with self.assertRaises(ValueError):
            edr._validate_target("quarantine_file", "relative/path")
        edr._validate_target("quarantine_file", "/tmp/evil.bin")

    def test_collect_artifacts(self):
        edr._validate_target("collect_artifacts", "")


class TestSiemIntegration(unittest.TestCase):
    def test_dns_ingest_produces_detection_with_mitre(self):
        now = time.time()
        evs = [{"type": "dns", "src_ip": "192.0.2.44", "qname": "b" * 60 + ".tunnel-test.example",
                "qtype": "TXT", "ts": now}]
        out = siem.ingest("test-net", evs, actor="test")
        self.assertEqual(out["accepted"], 1)
        rules = {d["rule_id"] for d in out["detections"]}
        self.assertIn("NET-DNS-C2-001", rules)
        det = [d for d in out["detections"] if d["rule_id"] == "NET-DNS-C2-001"][0]
        self.assertTrue(det["mitre"])

    def test_sigma_detection_persisted(self):
        now = time.time()
        evs = [{"type": "http", "src_ip": "192.0.2.45", "query": "x union select 1",
                "status": "200", "path": "/login", "ts": now}]
        out = siem.ingest("test-web", evs, actor="test")
        self.assertIn("SIGMA-web-union-select-yml",
                      {d["rule_id"] for d in out["detections"]})
        rows = siem.list_detections(50)
        row = [r for r in rows if r["rule_id"] == "SIGMA-web-union-select-yml"][0]
        self.assertTrue(row["mitre"])


if __name__ == "__main__":
    _boot()
    unittest.main(verbosity=2)
