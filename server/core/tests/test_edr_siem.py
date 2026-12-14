"""EDR / SIEM / SOAR engine test — false-positive negatives + true positives.

Run from the project root:
    python3 -m server.core.tests.test_edr_siem
"""
from __future__ import annotations

import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time

# Assignment, bukan setdefault: package `server` memuat .env (DATA_DIR=data)
# sebelum modul test dieksekusi, sehingga setdefault akan memakai DB proyek.
os.environ["DATA_DIR"] = tmpdir(prefix="garuda-edr-test-")

from server.core import detect, edr, events, siem, soar  # noqa: E402


def _boot() -> None:
    events.init_db()
    siem.init_db()
    edr.init_db()
    soar.init_db()
    siem.register_hook(soar.on_detection)


def _key(build_id: int) -> str:
    """The database only has the hash; the key is in the generated agent."""
    with open(edr.build_path(build_id), encoding="utf-8") as f:
        return f.read().split('AGENT_KEY = "', 1)[1].split('"', 1)[0]


def test_agent_build_and_vulndb() -> None:
    build = edr.create_build(name="unit-agent", server_url="http://127.0.0.1:18080",
                             interval=5, enable_response=False)
    assert build["id"] > 0
    path = edr.build_path(build["id"])
    assert path and os.path.isfile(path)
    with open(path, encoding="utf-8") as f:
        body = f.read()
    assert "{{" not in body
    assert "X-Agent-Key" in body and "ENABLE_RESPONSE = False" in body

    findings = edr.match_vulns([
        {"name": "openssh-server", "version": "1:8.9p1-3ubuntu0.1"},
        {"name": "openssl", "version": "3.0.2"},
        {"name": "bash", "version": "5.2"},
        {"name": "xz-utils", "version": "5.4.1"},
        {"name": "log4j-core", "version": "2.17.1"},
    ])
    got = {(f["cve"], f["package"]) for f in findings}
    assert ("CVE-2023-38408", "openssh-server") in got
    assert ("CVE-2023-0286", "openssl") in got
    assert not any(cve == "CVE-2022-3715" for cve, _ in got)
    assert not any(cve == "CVE-2024-3094" for cve, _ in got)
    assert not any(cve == "CVE-2021-44228" for cve, _ in got)


def test_benign_traffic_is_silent() -> None:
    now = time.time()
    before = len(siem.list_detections(limit=2000))
    benign = [
        {"type": "auth", "action": "success", "user": "admin",
         "src_ip": "203.0.113.9", "service": "ssh", "ts": now},
        {"type": "fim", "path": "/etc/hosts", "change": "modify",
         "old_sha256": "a" * 64, "new_sha256": "b" * 64, "host": "box"},
        {"type": "fim", "path": "/etc/mtab", "change": "modify",
         "old_sha256": "a" * 64, "new_sha256": "b" * 64, "host": "box"},
        {"type": "fim", "path": "/etc/nginx/nginx.conf", "change": "modify",
         "old_sha256": "a" * 64, "new_sha256": "b" * 64, "host": "box"},
        {"type": "fim", "path": "/etc/passwd", "change": "modify",
         "old_sha256": "a" * 64, "new_sha256": "a" * 64, "host": "box"},
        {"type": "http", "method": "GET", "path": "/search",
         "query": "q=hello+world", "src_ip": "198.51.100.7", "ts": now},
        {"type": "file", "path": "/tmp/clean", "sha256": "f" * 64, "host": "box"},
        {"type": "network", "src_ip": "198.51.100.9", "dst_port": 443, "ts": now},
        {"type": "rootkit", "indicator": "ld_preload",
         "path": "/etc/ld.so.preload", "detail": "", "host": "box"},
        {"type": "fim", "path": "/usr/bin/openssl", "change": "modify",
         "old_sha256": "a" * 64, "new_sha256": "b" * 64,
         "process": "dpkg", "host": "box"},
        {"type": "fim", "path": "/etc/systemd/system/pkg.service", "change": "create",
         "old_sha256": "", "new_sha256": "b" * 64,
         "process": "dpkg", "host": "box"},
        {"type": "behavior", "signals": ["persistence_cron", "persistence_systemd"],
         "process": "dpkg", "ts": now},
    ]
    out = siem.ingest("unit-benign", benign)
    assert out["detections"] == []
    assert len(siem.list_detections(limit=2000)) == before


def test_brute_force_and_soar() -> None:
    now = time.time()
    eps: dict[str, int] = {}
    for host in ("box", "other"):
        build = edr.create_build(name="brute-" + host,
                                 server_url="http://127.0.0.1:18080")
        key = _key(build["id"])
        reg = edr.register(key, {"host_id": host, "hostname": host, "os": "Linux"})
        eps[host] = int(reg["endpoint_id"])
    fails = [{"type": "auth", "action": "fail", "user": "root",
              "src_ip": "45.155.205.9", "service": "ssh", "host": "box", "ts": now}
             for _ in range(9)]
    out = siem.ingest("unit-brute", fails)
    rules = [d["rule_id"] for d in out["detections"]]
    assert "AUTH-BRUTE-001" in rules

    deadline = time.time() + 5
    runs = []
    while time.time() < deadline:
        runs = soar.list_runs(20)
        if runs and runs[0]["status"] in ("done", "partial", "error"):
            break
        time.sleep(0.1)
    assert runs and runs[0]["playbook_name"] == "Brute Force Response"
    assert runs[0]["status"] == "done"
    assert siem.list_incidents(5)

    acts = [a for a in edr.list_actions(50) if a["status"] == "pending"
            and a["kind"] == "block_ip" and a["target"] == "45.155.205.9"]
    assert len(acts) == 1, acts
    assert int(acts[0]["endpoint_id"]) == eps["box"]

    # cooldown: the same entity inside the window must not alert twice
    again = siem.ingest("unit-brute", fails)
    assert not any(d["rule_id"] == "AUTH-BRUTE-001" for d in again["detections"])

    # build baru dari host yang sama tidak menggandakan endpoint di konsol
    b2 = edr.create_build(name="brute-box-2", server_url="http://127.0.0.1:18080")
    edr.register(_key(b2["id"]),
                 {"host_id": "box", "hostname": "box", "os": "Linux"})
    hosts = [e["host_id"] for e in edr.list_endpoints()]
    assert len(hosts) == len(set(hosts)) == 2
    assert edr.stats()["endpoints"] == 2


def test_lockout_events_count_as_brute_force() -> None:
    now = time.time()
    locked = [{"type": "auth", "action": "locked", "user": "admin",
               "src_ip": "203.0.113.77", "service": "panel",
               "host": "cakra", "ts": now} for _ in range(8)]
    out = siem.ingest("unit-lockout", locked)
    ids = [d["rule_id"] for d in out["detections"]]
    assert "AUTH-BRUTE-001" in ids, ids


def test_web_fim_malware_rootkit() -> None:
    now = time.time()
    sqli = siem.ingest("unit-web", [{
        "type": "http", "method": "GET", "path": "/p",
        "query": "id=1' UNION SELECT password FROM users--",
        "src_ip": "91.219.236.4", "ts": now}])
    assert any(d["rule_id"] == "WEB-SQLI-001" for d in sqli["detections"])

    fim = siem.ingest("unit-fim", [{
        "type": "fim", "path": "/root/.ssh/authorized_keys", "change": "modify",
        "old_sha256": "a" * 64, "new_sha256": "c" * 64, "host": "box"}])
    assert any(d["rule_id"] == "FIM-SENS-001" for d in fim["detections"])

    mal = siem.ingest("unit-mal", [{
        "type": "file", "path": "/tmp/eicar",
        "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "host": "box"}])
    assert any(d["rule_id"] == "MALWARE-HASH-001" for d in mal["detections"])

    rk = siem.ingest("unit-rk", [
        {"type": "rootkit", "indicator": "ld_preload",
         "path": "/etc/ld.so.preload", "detail": "", "host": "box"},
        {"type": "rootkit", "indicator": "known_path",
         "path": "/usr/lib/libprocesshider.so", "detail": "", "host": "box2"},
    ])
    hits = [d for d in rk["detections"] if d["rule_id"] == "ROOTKIT-001"]
    assert len(hits) == 1 and hits[0]["severity"] == "high"

    fim_tp = siem.ingest("unit-fim-tp", [{
        "type": "fim", "path": "/usr/bin/curl", "change": "modify",
        "old_sha256": "a" * 64, "new_sha256": "d" * 64,
        "process": "bash", "host": "box"}])
    assert any(d["rule_id"] == "FIM-SENS-001" for d in fim_tp["detections"])

    beh = siem.ingest("unit-beh", [
        {"type": "behavior", "signals": ["persistence_cron"],
         "process": "bash", "host": "box2", "ts": now},
        {"type": "behavior", "signals": ["persistence_systemd"],
         "process": "bash", "host": "box2", "ts": now}])
    assert any(d["rule_id"] == "MALWARE-BEHAV-001" for d in beh["detections"])


def test_allowlist_and_active_response() -> None:
    allow = siem.add_allow("ip", "192.0.2.44", "unit allow")
    now = time.time()
    fails = [{"type": "auth", "action": "fail", "user": "root",
              "src_ip": "192.0.2.44", "service": "ssh", "ts": now}
             for _ in range(12)]
    out = siem.ingest("unit-allow", fails)
    assert not any(d["rule_id"] == "AUTH-BRUTE-001" for d in out["detections"])
    siem.del_allow(allow["id"])

    build = edr.create_build(name="resp-agent", server_url="http://127.0.0.1:18080")
    key = _key(build["id"])
    reg = edr.register(key, {"host_id": "unit-host",
                             "hostname": "unit-host", "os": "Linux",
                             "packages": []})
    assert reg and reg["endpoint_id"] > 0
    action = edr.queue_action(reg["endpoint_id"], "block_ip", "198.51.100.66")
    pending = [a for a in edr.list_actions(20) if a["id"] == action["id"]]
    assert pending and pending[0]["status"] == "pending"
    assert edr.take_actions(key, {"host_id": "unit-host"}) == []
    edr.approve_action(action["id"])
    dispatched = edr.take_actions(key, {"host_id": "unit-host"})
    assert dispatched and dispatched[0]["kind"] == "block_ip"
    edr.action_result(key, action["id"], {"ok": True, "rc": 0})
    done = [a for a in edr.list_actions(20) if a["id"] == action["id"]][0]
    assert done["status"] == "executed"


def test_telemetry_pkg_upgrade_is_silent() -> None:
    build = edr.create_build(name="pkg-agent", server_url="http://127.0.0.1:18080")
    key = _key(build["id"])
    info = {"host_id": "pkg-host", "hostname": "pkg-host", "os": "Linux"}
    edr.register(key, info)
    before = len(siem.list_detections(limit=2000))
    upgraded = edr.telemetry(key, {"info": info, "fim": [
        {"path": "/etc/cron.d/pkg", "change": "create",
         "old_sha256": "", "new_sha256": "e" * 64, "process": "dpkg"},
        {"path": "/etc/systemd/system/pkg.service", "change": "create",
         "old_sha256": "", "new_sha256": "f" * 64, "process": "dpkg"},
    ]})
    assert upgraded["detections"] == []
    assert len(siem.list_detections(limit=2000)) == before

    evil = edr.telemetry(key, {"info": info, "fim": [
        {"path": "/etc/cron.d/evil", "change": "create",
         "old_sha256": "", "new_sha256": "1" * 64, "process": "bash"},
        {"path": "/etc/systemd/system/evil.service", "change": "create",
         "old_sha256": "", "new_sha256": "2" * 64, "process": "bash"},
    ]})
    ids = [d["rule_id"] for d in evil["detections"]]
    assert "MALWARE-BEHAV-001" in ids and "FIM-SENS-001" in ids


def test_soar_generator_and_indexer() -> None:
    gen = soar.generate_playbook("respons brute force SSH dan blokir IP")
    assert gen["name"] and gen["steps"]
    assert any(s["kind"] == "create_incident" for s in gen["steps"])
    pb = soar.create_from_generated(gen)
    assert pb["id"] > 0 and soar.list_triggers(pb["id"])

    idx = soar.indexer_search("", "all", 20)
    assert set(idx) == {"events", "detections", "runs"}


def main() -> None:
    _boot()
    test_agent_build_and_vulndb()
    test_benign_traffic_is_silent()
    test_brute_force_and_soar()
    test_lockout_events_count_as_brute_force()
    test_web_fim_malware_rootkit()
    test_telemetry_pkg_upgrade_is_silent()
    test_allowlist_and_active_response()
    test_soar_generator_and_indexer()
    print("EDR/SIEM/SOAR OK")


if __name__ == "__main__":
    main()
