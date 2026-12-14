"""Tes multi-tenant SIEM: isolasi event, deteksi, dan state per tenant."""
import os
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-test-")
from server.core import events, siem  # noqa: E402

events.init_db()
siem.init_db()

now = __import__("time").time()

# Sumber terpisah per tenant
s1 = siem.create_source("fw", tenant="acme")
s2 = siem.create_source("fw", tenant="blueco")
assert s1["token"] != s2["token"], "token harus unik"

# Brute force dari IP yang sama di dua tenant
evs = lambda ip: [{"ts": now - 30 + i, "type": "auth", "action": "failed",
                   "src_ip": ip, "user": "root", "service": "ssh"} for i in range(10)]
r1 = siem.ingest("acme/fw", evs("203.0.113.50"), tenant="acme")
r2 = siem.ingest("blueco/fw", evs("203.0.113.50"), tenant="blueco")
assert len(r1["detections"]) == 1, r1
assert len(r2["detections"]) == 1, r2
assert r1["detections"][0]["tenant"] == "acme"
assert r2["detections"][0]["tenant"] == "blueco"

# State terisolasi
a = siem.state(tenant="acme")
b = siem.state(tenant="blueco")
assert a["tenant"] == "acme" and b["tenant"] == "blueco"
assert all(s["tenant_id"] == "acme" for s in a["sources"])
assert all(s["tenant_id"] == "blueco" for s in b["sources"])
assert len(a["detections"]) == 1 and len(b["detections"]) == 1

# Event search terisolasi
ea = siem.search_events(tenant="acme")
eb = siem.search_events(tenant="blueco")
assert all(e["tenant_id"] == "acme" for e in ea), ea[:1]
assert all(e["tenant_id"] == "blueco" for e in eb), eb[:1]

# Tenant default tidak tercampur
assert "acme" in siem.list_tenants() and "blueco" in siem.list_tenants()
assert "default" in siem.list_tenants()
d = siem.state(tenant="default")
assert d["detections"] == []

# Cooldown lintas tenant tidak saling blokir (rule sama, entity sama)
r3 = siem.ingest("acme/fw", evs("203.0.113.50"), tenant="acme")
assert r3["detections"] == []  # dedup in-window di tenant yang sama

print("OK: tenant isolation, dedup per-tenant, state/scoped query")
