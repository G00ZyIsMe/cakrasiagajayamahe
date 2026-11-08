"""Attack stream generator — deterministik, fixed-seed.

Menulis /logs/attacks.jsonl yang dikonsumsi SOC Defender agent.
Seed=42 → urutan serangan identitas di setiap run = demo bisa dirumpun.
DEMO_SPEED=10x → fase 2 detik; 1x → realtime.
"""
import json
import os
import random
import time
import urllib.parse
import urllib.request

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

SEED = int(os.environ.get("ATTACK_SEED", "42"))
SPEED = int(str(os.environ.get("DEMO_SPEED", "10x")).rstrip("x"))
TARGET = os.environ.get("TARGET", "http://portal-data-satuan:5000")
LOG = os.environ.get("STREAM_LOG", "/logs/attacks.jsonl")

FASE = [
    {"name": "recon",       "n": 8,  "paths": ["/robots.txt", "/admin", "/dashboard", "/.env", "/backup.sql"]},
    {"name": "bruteforce",  "n": 24, "creds": [("admin", f"pw{i:04d}") for i in range(24)]},          # ← nanti kena auto-block HITL
    {"name": "sqli",        "n": 6,  "payloads": ["' OR '1'='1", "admin'--", "1;DROP TABLE—"]},        # ← vuln analyst & exploit
    {"name": "admin_probe", "n": 3,  "paths": ["/admin"]},                                              # ← V-03 kena
]


def log(rec):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")


def http(method, url, data=None, tries=2):
    for i in range(tries):
        try:
            body = urllib.parse.urlencode(data).encode() if data else None
            req = urllib.request.Request(url, data=body, method=method)
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status, dict(r.headers)
        except Exception as e:  # warm-up hiccup → retry sekali, lalu log tetap jalan
            if i == tries - 1:
                return 503, {"error": str(e)}
            time.sleep(0.05)
    return 503, {"error": "unreachable"}


random.seed(SEED)
SRC = f"203.0.113.{random.randint(2, 250)}"     # IP "serang" tetap, mudah auto-block
os.makedirs(os.path.dirname(LOG), exist_ok=True)
log({"ts": time.time(), "event": "stream_start", "seed": SEED, "speed": SPEED, "src_ip": SRC})

for phase in FASE:
    log({"ts": time.time(), "event": "phase_start", "phase": phase["name"], "src_ip": SRC})
    if phase["name"] == "bruteforce":
        for i, (u, p) in enumerate(phase["creds"]):
            st, _ = http("POST", f"{TARGET}/login", {"username": u, "password": p})
            log({"ts": time.time(), "event": "http_request", "src_ip": SRC,
                 "method": "POST", "path": "/login", "status": st, "attempt": i + 1})
            time.sleep(1.5 / SPEED)
    elif phase["name"] == "sqli":
        for i, pl in enumerate(phase["payloads"]):
            url = f"{TARGET}/login?u={urllib.parse.quote(pl)}&p=x"
            st, _ = http("GET", url)
            log({"ts": time.time(), "event": "http_request", "src_ip": SRC,
                 "method": "GET", "path": f"/login?u={pl}", "status": st})
            time.sleep(2 / SPEED)
    else:
        for pth in phase["paths"]:
            st, _ = http("GET", TARGET + pth)
            log({"ts": time.time(), "event": "http_request", "src_ip": SRC,
                 "method": "GET", "path": pth, "status": st})
            time.sleep(1 / SPEED)

log({"ts": time.time(), "event": "stream_end", "src_ip": SRC})
# generator selesai → orchestrator SOC/analyst kawal sisa alur
