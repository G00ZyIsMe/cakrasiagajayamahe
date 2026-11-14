"""Threat Intelligence — pluggable provider, hemat duid, fallback offline.

Falsafah "bawa payung sebelum hujan": Garuda tak hanya defend (reaktif), tapi
antisipasi (proaktif) — memeriksa reputasi IP/domain SEBELUM ancaman jadi insiden.

Desain pluggable: tiap provider membaca API key dari env. Bila key KOSONG, provider
itu diskip — lookup tetap berfungsi lewat provider lain yang punya key, atau fallback
ke verdict "unknown" (demo hidup tanpa key berbayar). OTX & AbuseIPDB punya tier
gratis — mulai dari situ, key berbayar (Shodan/FOFA/IntelX) diisi belakangan.

Semua lookup ter-audit (INTEL_LOOKUP) dan cache singkat agar tak boros kuota gratis.
"""
from __future__ import annotations

import ipaddress
import os
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout, as_completed

import httpx

from . import events

# LeakIX menolak lewat proxy operator (502); host ini harus direct.
_no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
_missing = [h for h in ("leakix.net",) if h not in _no_proxy]
if _missing:
    _merged = ",".join(p for p in [_no_proxy, *_missing] if p)
    os.environ["NO_PROXY"] = _merged
    os.environ["no_proxy"] = _merged

CACHE_TTL = 300.0      # detik — hemat kuota gratis, hindari lookup berulang
TIMEOUT = 8.0          # per-provider; lookup paralel, bukan berurutan
LOOKUP_BUDGET = 10.0   # total anggaran 1 lookup — provider yang lewat dibiarkan, hasil parsial
_cache: dict[str, tuple[float, dict]] = {}

# Registrasi provider: nama → env key. Mudah tambah provider baru di sini.
# LeakIX memakai env LEAKIX_APIKEY (tanpa underscore) — dipetakan eksplisit.
_PROVIDERS = {
    "abuseipdb": os.environ.get("ABUSEIPDB_API_KEY", ""),
    "otx": os.environ.get("OTX_API_KEY", ""),
    "virustotal": os.environ.get("VT_API_KEY", ""),
    "shodan": os.environ.get("SHODAN_API_KEY", ""),
    "leakix": os.environ.get("LEAKIX_APIKEY", "") or os.environ.get("LEAKIX_API_KEY", ""),
    "fofa": os.environ.get("FOFA_API_KEY", ""),
    "intelx": os.environ.get("INTELX_API_KEY", ""),
    "ipinfo": os.environ.get("IPINFO_API_KEY", ""),
    "rapidapi": os.environ.get("RAPIDAPI_KEY", ""),
}


def enabled_providers() -> list[str]:
    return [n for n, k in _PROVIDERS.items() if k]


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ── provider individual: tiap mengembalikan dict {source, malicious, score, summary}
# atau None bila key kosong / error / bukan tipe indikator yang didukung.

def _abuseipdb(ip: str) -> dict | None:
    key = _PROVIDERS["abuseipdb"]
    if not key:
        return None
    r = httpx.get("https://api.abuseipdb.com/api/v2/check",
                  params={"ipAddress": ip, "maxAgeInDays": 90},
                  headers={"Key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()["data"]
    score = d.get("abuseConfidenceScore", 0)
    return {"source": "abuseipdb", "malicious": score >= 50, "score": score,
            "summary": f"abuseScore={score}% reports={d.get('totalReports', 0)} "
                       f"country={d.get('countryCode', '?')} usage={d.get('usageType', '?')}"}


def _otx(ind: str) -> dict | None:
    key = _PROVIDERS["otx"]
    if not key:
        return None
    kind = "IPv4" if _is_ip(ind) else "domain"
    r = httpx.get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ind}/general",
                  headers={"X-OTX-API-KEY": key}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    pulses = d.get("pulse_info", {}).get("count", 0)
    return {"source": "otx", "malicious": pulses > 0, "score": pulses,
            "summary": f"pulses={pulses} reputation={d.get('reputation', '?')}"}


def _virustotal(ind: str) -> dict | None:
    key = _PROVIDERS["virustotal"]
    if not key:
        return None
    typ = "ip_addresses" if _is_ip(ind) else "domains"
    r = httpx.get(f"https://www.virustotal.com/api/v3/{typ}/{ind}",
                  headers={"x-apikey": key}, timeout=TIMEOUT)
    r.raise_for_status()
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    mal = stats.get("malicious", 0)
    return {"source": "virustotal", "malicious": mal > 0, "score": mal,
            "summary": f"malicious={mal} suspicious={stats.get('suspicious', 0)} "
                       f"harmless={stats.get('harmless', 0)}"}


def _leakix(ind: str) -> dict | None:
    key = _PROVIDERS["leakix"]
    if not key:
        return None
    kind = "host" if _is_ip(ind) else "domain"
    r = httpx.get(f"https://leakix.net/{kind}/{ind}",
                  headers={"api-key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    if r.status_code == 404:
        return {"source": "leakix", "malicious": False, "score": 0,
                "summary": "tak ada exposure/leak tercatat"}
    r.raise_for_status()
    d = r.json()
    services = d.get("Services") or d.get("services") or []
    leaks = d.get("Leaks") or d.get("leaks") or []
    # perkaya: severity tertinggi + flag infected/ransom — ini sinyal bahaya sesungguhnya
    sev_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    worst, infected, max_rows = "", False, 0
    for lk in leaks:
        ds = (lk.get("dataset") or {})
        infected = infected or bool(ds.get("infected"))
        max_rows = max(max_rows, int(ds.get("rows") or 0))
        s = (lk.get("leak", {}) or {}).get("severity") or lk.get("severity") or ""
        if sev_rank.get(str(s).lower(), -1) > sev_rank.get(worst, -1):
            worst = str(s).lower()
    open_ports = sorted({str(s.get("port")) for s in services if s.get("port")})[:8]
    malicious = bool(leaks) and (infected or worst in ("critical", "high"))
    summary = (f"services={len(services)} leaks={len(leaks)}"
               + (f" severity={worst}" if worst else "")
               + (" INFECTED/ransom" if infected else "")
               + (f" rows_bocor={max_rows}" if max_rows else "")
               + (f" port={','.join(open_ports)}" if open_ports else ""))
    return {"source": "leakix", "malicious": malicious, "score": len(leaks),
            "summary": summary, "infected": infected, "severity": worst,
            "leaks": len(leaks), "services": len(services), "ports": open_ports}


def _leakix_page(query: str, scope: str, page: int) -> list:
    """Satu halaman hasil pencarian LeakIX. Mengembalikan list event mentah."""
    key = _PROVIDERS["leakix"]
    r = httpx.get("https://leakix.net/search",
                  params={"q": query, "scope": scope, "page": int(page)},
                  headers={"api-key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    if r.status_code == 429:
        # hormati header x-limited-for bila ada (default ~1 detik antar-request)
        wait = 1.0
        try:
            wait = max(0.3, float(r.headers.get("x-limited-for", "1s").rstrip("ms")) / (1000 if "ms" in r.headers.get("x-limited-for", "") else 1))
        except Exception:
            pass
        import time as _t
        _t.sleep(min(wait, 3.0))
        r = httpx.get("https://leakix.net/search",
                      params={"q": query, "scope": scope, "page": int(page)},
                      headers={"api-key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    r.raise_for_status()
    try:
        items = r.json()
    except Exception:
        items = []
    return items if isinstance(items, list) else []


def leakix_search(query: str, scope: str = "leak", page: int = 0, limit: int = 10,
                  pages: int = 1) -> dict:
    """Pencarian penuh LeakIX pakai YQL. scope: 'leak' (kebocoran) atau 'service' (banner).
    pages>1 = crawl beberapa halaman berurutan (rate-limited ~1rps, dijeda sopan).
    Contoh query: '+port:9200 +leak.dataset.infected:true', '+plugin:GitConfigPlugin'.
    Premium membuka volume & filter lebih luas."""
    key = _PROVIDERS["leakix"]
    if not key:
        return {"ok": False, "error": "LEAKIX_APIKEY kosong"}
    scope = scope if scope in ("leak", "service") else "leak"
    pages = max(1, min(int(pages or 1), 10))  # cap 10 halaman — jaga rate-limit & waktu
    items: list = []
    import time as _t
    for p in range(int(page), int(page) + pages):
        chunk = _leakix_page(query, scope, p)
        items.extend(chunk)
        if not chunk:          # halaman kosong → sudah habis, berhenti crawl
            break
        if p < int(page) + pages - 1:
            _t.sleep(1.05)     # jeda sopan antar-halaman (~1 rps)
    out = []
    for e in items[:limit]:
        if not isinstance(e, dict):
            continue
        leak = e.get("leak") or {}
        ds = leak.get("dataset") or e.get("dataset") or {}
        creds = (e.get("service") or {}).get("credentials") or {}
        http = e.get("http") or {}
        # LeakIX memakai event_source/event_pipeline; severity di leak.severity
        plugin = e.get("event_source") or e.get("plugin")
        sev = leak.get("severity") or e.get("severity") or ""
        out.append({
            "ip": e.get("ip"), "host": e.get("host"), "port": e.get("port"),
            "plugin": plugin, "severity": sev,
            "infected": bool(ds.get("infected")), "rows": ds.get("rows"),
            "files": ds.get("files"), "size": ds.get("size"),
            "ransom_notes": ds.get("ransom_notes"),
            "leak_type": leak.get("type"), "stage": leak.get("stage"),
            "url": http.get("url"), "http_status": http.get("status"),
            "http_title": http.get("title"),
            "creds": {k: creds.get(k) for k in ("noauth", "username", "password", "key", "raw") if creds.get(k)},
            "geo": (e.get("geoip") or {}).get("country_name"),
            "org": (e.get("network") or {}).get("organization_name"),
            "summary": (e.get("summary") or e.get("data") or ""),
            "time": e.get("time"),
            "fp": e.get("event_fingerprint"),
        })
    return {"ok": True, "query": query, "scope": scope, "count": len(out),
            "fetched": len(items), "results": out}


_plugins_cache: dict = {"at": 0.0, "rows": []}


def leakix_plugins() -> dict:
    """Daftar semua plugin deteksi LeakIX asli + jumlah event (1h/24h/7d).
    Hasil di-cache 10 mnt — daftar plugin jarang berubah & endpoint rate-limited ~1rps."""
    key = _PROVIDERS["leakix"]
    if not key:
        return {"ok": False, "error": "LEAKIX_APIKEY kosong", "plugins": []}
    import time as _t
    now = _t.time()
    if _plugins_cache["rows"] and now - _plugins_cache["at"] < 600:
        return {"ok": True, "plugins": _plugins_cache["rows"], "cached": True}
    r = httpx.get("https://leakix.net/api/plugins",
                  headers={"api-key": key, "Accept": "application/json"}, timeout=TIMEOUT)
    if r.status_code == 429:
        return {"ok": False, "error": "rate-limited LeakIX (429)", "plugins": []}
    r.raise_for_status()
    rows = []
    for p in (r.json() if isinstance(r.json(), list) else []):
        if not isinstance(p, dict):
            continue
        rows.append({"name": p.get("name"), "description": p.get("description", ""),
                     "c1h": p.get("event_count1h", 0), "c24h": p.get("event_count24h", 0),
                     "c7d": p.get("event_count7d", 0)})
    rows.sort(key=lambda x: -(x["c24h"] or 0))
    _plugins_cache.update({"at": now, "rows": rows})
    return {"ok": True, "plugins": rows}


def _ipinfo(ip: str) -> dict | None:
    if not _is_ip(ip):
        return None
    key = _PROVIDERS["ipinfo"]
    if not key:
        return None
    r = httpx.get(f"https://ipinfo.io/{ip}/json", params={"token": key}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    return {"source": "ipinfo", "malicious": False, "score": 0,
            "summary": f"geo={d.get('city','?')},{d.get('country','?')} org={d.get('org','?')}"}


def _intelx(ind: str) -> dict | None:
    key = _PROVIDERS["intelx"]
    if not key:
        return None
    # Intelligent Search 2-step: POST search → GET result. Gratis tier terbatas.
    h = {"x-key": key, "Content-Type": "application/json"}
    r = httpx.post("https://2.intelx.io/intelligent/search",
                   headers=h, json={"term": ind, "maxresults": 5, "media": 0,
                                    "sort": 2, "timeout": 10},
                   timeout=TIMEOUT)
    r.raise_for_status()
    sid = r.json().get("id")
    if not sid:
        return None
    import time as _t
    _t.sleep(1.0)
    rr = httpx.get("https://2.intelx.io/intelligent/search/result",
                   headers=h, params={"id": sid, "limit": 5}, timeout=TIMEOUT)
    rr.raise_for_status()
    recs = rr.json().get("records", [])
    n = len(recs)
    return {"source": "intelx", "malicious": n > 0, "score": n,
            "summary": f"breach/leak records={n}" + (" — indikator muncul di kebocoran" if n else "")}


def _rapidapi(ip: str) -> dict | None:
    if not _is_ip(ip):
        return None
    key = _PROVIDERS["rapidapi"]
    host = os.environ.get("RAPIDAPI_HOST", "")
    if not key or not host:
        return None
    r = httpx.get(f"https://{host}/", params={"ip": ip},
                  headers={"x-rapidapi-key": key, "x-rapidapi-host": host}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    risk = d.get("risk", d.get("risk_score", 0)) or 0
    try:
        risk = int(risk)
    except (TypeError, ValueError):
        risk = 0
    return {"source": "rapidapi", "malicious": risk >= 70, "score": risk,
            "summary": f"risk={risk} vpn={d.get('vpn','?')} proxy={d.get('proxy','?')} tor={d.get('tor','?')}"}


_LOOKUPS = {"abuseipdb": _abuseipdb, "otx": _otx, "virustotal": _virustotal,
            "leakix": _leakix, "ipinfo": _ipinfo, "intelx": _intelx, "rapidapi": _rapidapi}


def lookup(indicator: str) -> dict:
    """Agregasi semua provider yang punya key. Kembalikan verdict gabungan + per-sumber."""
    ind = indicator.strip()
    if not ind:
        return {"indicator": ind, "verdict": "invalid", "sources": [],
                "note": "indikator kosong"}

    hit = _cache.get(ind)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return {**hit[1], "cached": True}

    sources: list[dict] = []
    errors: list[str] = []
    names = [n for n in enabled_providers() if n in _LOOKUPS]
    if names:
        deadline = time.monotonic() + LOOKUP_BUDGET
        pool = ThreadPoolExecutor(max_workers=min(8, len(names)),
                                  thread_name_prefix="intel")
        futures = {pool.submit(_LOOKUPS[n], ind): n for n in names}
        try:
            for fut in as_completed(futures, timeout=max(0.1, deadline - time.monotonic())):
                name = futures[fut]
                try:
                    res = fut.result()
                    if res:
                        sources.append(res)
                except Exception as e:  # provider down/quota → catat, lanjut provider lain
                    errors.append(f"{name}: {type(e).__name__}")
        except FutureTimeout:
            done = {futures[f] for f in futures if f.done()}
            late = [n for n in names if n not in done]
            errors.append("timeout: " + ", ".join(late))
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        sources.sort(key=lambda s: str(s.get("source") or ""))

    if not names:
        verdict, note = "unknown", "belum ada API key intel terpasang (isi di .env). " \
                                   "Mulai gratis: AbuseIPDB / AlienVault OTX."
    elif not sources:
        verdict, note = "unknown", "provider terpasang tapi tak menjawab: " + "; ".join(errors)
    else:
        mal = sum(1 for s in sources if s["malicious"])
        verdict = "malicious" if mal else "clean"
        note = f"{mal}/{len(sources)} sumber menandai jahat"

    out = {"indicator": ind, "type": "ip" if _is_ip(ind) else "domain/hash",
           "verdict": verdict, "sources": sources, "note": note,
           "providers_active": enabled_providers()}
    _cache[ind] = (time.time(), out)
    events.audit("agent", "INTEL_LOOKUP", f"{ind} -> {verdict} ({len(sources)} sumber)")
    return out
