#!/usr/bin/env python3
"""Load test ingest Zeek: 10.000 event/menit selama 10 menit, ukur loss.

Jalankan: python3 tools/load_zeek.py [--minutes 10] [--rate 10000]
Hasil: benchmark.md + ringkasan stdout.
"""
import argparse
import json
import os
import statistics
import time
import urllib.error
import urllib.request

BASE = os.environ.get("GARUDA_BASE", "http://127.0.0.1:8080")
USER = os.environ.get("GARUDA_USER", "admin")
PASS = os.environ.get("GARUDA_PASS", "garuda-3n9iO0FlEx8i")


def call(method, path, token=None, body=None, headers=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    if headers:
        h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"{}"), time.time() - t0
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), time.time() - t0


def zeek_batch(n, seq):
    lines = ["#separator \\x09",
             "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\tconn_state"]
    now = time.time()
    for i in range(n):
        k = seq * n + i
        src = "10.60.%d.%d" % ((k // 250) % 250, k % 250)
        lines.append("%.3f\tC%d\t%s\t4%04d\t93.184.216.34\t443\ttcp\thttps\t%d\t%d\tSF"
                     % (now, k, src, 1000 + k % 5000, 800 + k % 900, 1200 + k % 2000))
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=10.0)
    ap.add_argument("--rate", type=int, default=10000, help="event per menit")
    args = ap.parse_args()
    st, login, _ = call("POST", "/api/login", body={"username": USER, "password": PASS})
    tok = (login or {}).get("token")
    if not tok:
        raise SystemExit("login gagal: %s" % login)
    name = "zeek-load-%d" % int(time.time())
    st, src, _ = call("POST", "/api/siem/sources", tok, {"name": name, "kind": "firewall"})
    if not src.get("token"):
        raise SystemExit("gagal membuat source: %s" % src)
    batch = max(1, args.rate // 10)  # 10 batch per menit (tiap 6 detik)
    interval = 60.0 / 10
    total_batches = int(args.minutes * 10)
    sent = accepted = detections = 0
    lat = []
    errors = []
    t0 = time.time()
    for seq in range(total_batches):
        text = zeek_batch(batch, seq)
        st, out, dt = call("POST", "/api/siem/ingest/net", tok,
                           {"format": "zeek", "source": name, "text": text})
        sent += batch
        lat.append(dt)
        if st == 200:
            accepted += int(out.get("accepted") or 0)
            detections += len(out.get("detections") or [])
        else:
            errors.append("%s %s" % (st, str(out)[:120]))
        time.sleep(max(0.0, interval - dt))
    duration = time.time() - t0
    lost = sent - accepted
    p50 = statistics.median(lat) if lat else 0
    p95 = sorted(lat)[int(len(lat) * 0.95) - 1] if lat else 0
    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "duration_sec": round(duration, 1),
        "rate_per_min": args.rate,
        "batches": total_batches,
        "sent": sent,
        "accepted": accepted,
        "lost": lost,
        "loss_pct": round(100.0 * lost / max(sent, 1), 4),
        "events_per_sec": round(accepted / max(duration, 0.001), 1),
        "latency_p50_ms": round(p50 * 1000, 1),
        "latency_p95_ms": round(p95 * 1000, 1),
        "latency_max_ms": round(max(lat) * 1000, 1) if lat else 0,
        "detections": detections,
        "errors": errors[:5],
        "source": name,
    }
    md = ["# Benchmark ingest Zeek", "",
          "| metrik | nilai |", "|---|---|",
          "| durasi | %.1f s |" % report["duration_sec"],
          "| target rate | %d event/menit |" % args.rate,
          "| terkirim | %d |" % sent,
          "| diterima | %d |" % accepted,
          "| hilang | %d (%.4f%%) |" % (lost, report["loss_pct"]),
          "| throughput | %.1f event/s |" % report["events_per_sec"],
          "| latensi p50 / p95 / max | %.1f / %.1f / %.1f ms |" % (
              report["latency_p50_ms"], report["latency_p95_ms"], report["latency_max_ms"]),
          "| deteksi selama load | %d |" % detections, "",
          "Kriteria lulus: loss = 0 dan tidak ada error HTTP.", ""]
    with open("benchmark.md", "w") as f:
        f.write("\n".join(md))
    print(json.dumps(report, indent=2))
    if lost or errors:
        raise SystemExit(1)
    print("LOAD PASS")


if __name__ == "__main__":
    main()
