#!/usr/bin/env python3
"""Korpus false-positive: 131 event benign, 63 query SQL wajar, 100 DNS acak,
dan traffic backup ke allowlist. Target: nol detection.

Jalankan: python3 tools/fp_corpus.py
Hasil: fp-report.json (exit 1 bila ada detection).
"""
import json
import os
import random
import string
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TMP = tempfile.mkdtemp(prefix="cakra-fp-")
os.environ["DATA_DIR"] = TMP
os.environ.setdefault("SCOPE_MANIFEST", str(ROOT / "tools" / "scope.manifest.json"))
sys.path.insert(0, str(ROOT))

from server.core import events, siem  # noqa: E402

random.seed(20261108)
NOW = time.time()


def _rand(n=10):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def benign_events():
    evs = []
    paths = ["/", "/products", "/cart", "/checkout", "/account", "/search",
             "/api/v1/orders", "/blog/how-to-choose", "/help/faq", "/login"]
    queries = ["page=2", "q=sepatu+lari", "sort=price_asc", "filter=blue&size=42",
               "category=electronics", "lang=id", "utm_source=newsletter",
               "q=select+a+gift", "ref=homepage", "page=1&limit=20"]
    for i in range(40):
        evs.append({"type": "http", "method": random.choice(["GET", "POST"]),
                    "path": random.choice(paths), "query": random.choice(queries),
                    "status": random.choice([200, 200, 200, 204, 301, 404]),
                    "src_ip": "203.0.113.%d" % (i + 1), "ts": NOW - i * 3})
    for i in range(30):
        evs.append({"type": "auth", "action": "success" if i % 5 else "fail",
                    "user": "user%d" % (i % 10), "src_ip": "198.18.0.%d" % (i + 1),
                    "service": "ssh", "ts": NOW - i * 4})
    procs = [("bash", "bash -lc ls -la"), ("python3", "python3 app.py"),
             ("nginx", "nginx: worker process"), ("sshd", "sshd: user@pts/0"),
             ("systemd", "/sbin/init"), ("cron", "cron -f"), ("ls", "ls -la /tmp"),
             ("git", "git status"), ("node", "node server.js"), ("docker", "dockerd")]
    for i in range(20):
        name, detail = random.choice(procs)
        evs.append({"type": "process", "process": name, "detail": detail,
                    "user": "svc", "ts": NOW - i * 5})
    for i in range(20):
        evs.append({"type": "dns", "qname": "%s.cdn-example.com" % _rand(10),
                    "qtype": random.choice(["A", "AAAA"]), "src_ip": "198.18.1.%d" % (i + 1),
                    "ts": NOW - i * 6})
    for i in range(21):
        evs.append({"type": "network", "src_ip": "198.18.2.%d" % (i + 1),
                    "dst_ip": "93.184.216.34", "dst_port": 443, "proto": "tcp",
                    "bytes_out": random.randint(800, 900_000),
                    "bytes_in": random.randint(2_000, 3_000_000),
                    "domain": "static.example.com", "ts": NOW - i * 7})
    return evs


def benign_sql():
    evs = []
    base = ["SELECT id, name FROM products WHERE id = 42",
            "SELECT * FROM users WHERE email LIKE 'a%'",
            "INSERT INTO cart (user_id, sku) VALUES (7, 'ABC-1')",
            "UPDATE profile SET city = 'Bandung' WHERE id = 9",
            "DELETE FROM sessions WHERE expires_at < NOW()",
            "SELECT COUNT(*) FROM orders WHERE status = 'paid'",
            "SELECT p.name, c.name FROM products p JOIN categories c ON c.id = p.cat_id",
            "SELECT * FROM logs ORDER BY created_at DESC LIMIT 50",
            "SELECT id FROM tickets WHERE subject LIKE '%refund%'",
            "SELECT * FROM inventory WHERE qty BETWEEN 1 AND 10"]
    for i in range(63):
        q = base[i % len(base)]
        evs.append({"type": "http", "method": "GET", "path": "/api/query",
                    "query": "sql=" + q.replace(" ", "+").replace("'", "%27"),
                    "status": 200, "src_ip": "203.0.114.%d" % (i + 1),
                    "ts": NOW - i * 2})
    return evs


def random_dns():
    evs = []
    for i in range(100):
        evs.append({"type": "dns", "qname": "%s.%s.example.net" % (_rand(8), _rand(12)),
                    "qtype": random.choice(["A", "AAAA"]),
                    "src_ip": "198.18.3.%d" % (i + 1), "ts": NOW - i * 1.5})
    return evs


def backup_allowlist():
    evs = []
    for i in range(5):
        evs.append({"type": "network", "src_ip": "10.20.30.50", "dst_ip": "10.20.30.40",
                    "dst_port": 445, "proto": "tcp", "share": "BACKUP$",
                    "bytes_out": 500 * 1024 * 1024, "bytes_in": 1024,
                    "action": "success", "ts": NOW - i})
    for i in range(2):
        evs.append({"type": "network", "src_ip": "10.20.30.50",
                    "dst_ip": "10.20.31.%d" % (10 + i), "dst_port": 445,
                    "proto": "tcp", "share": "ADMIN$", "action": "success",
                    "ts": NOW - i})
    return evs


def main():
    events.init_db()
    siem.init_db()
    groups = {"benign": benign_events(), "sql_benign": benign_sql(),
              "dns_random": random_dns(), "backup_allowlist": backup_allowlist()}
    detections = []
    t0 = time.time()
    for name, evs in groups.items():
        out = siem.ingest("fp-" + name, evs, actor="fp-corpus")
        for d in out.get("detections") or []:
            d["_corpus"] = name
            detections.append(d)
    duration = round(time.time() - t0, 2)
    total = sum(len(v) for v in groups.values())
    report = {
        "ok": not detections,
        "zero_fp": not detections,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "duration_sec": duration,
        "events": total,
        "corpus": {k: len(v) for k, v in groups.items()},
        "detections": detections,
        "data_dir": TMP,
    }
    (ROOT / "fp-report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps({k: report[k] for k in ("ok", "events", "duration_sec", "corpus")},
                     ensure_ascii=False))
    if detections:
        for d in detections[:20]:
            print("FP", d.get("_corpus"), d.get("rule_id"), d.get("title"))
        raise SystemExit(1)
    print("FP PASS: 0 detection dari %d event" % total)


if __name__ == "__main__":
    main()
