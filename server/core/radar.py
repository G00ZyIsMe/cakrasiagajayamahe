"""Emerging Threat / 0-Day Radar — deteksi ancaman yang BARU muncul.

LeakIX (modul hunting) melihat kebocoran yang SUDAH terekspos. Radar ini kebalikannya:
mengintip ancaman yang SEDANG naik — CVE baru yang sudah punya exploit tapi belum ada
patch (calon 0-day), kredensial yang baru bocor (infostealer), dan IP jahat yang aktif.

Sumber (semuanya gratis / free-tier, selaras falsafah "hemat duid"):

  * ValtersIT  — https://api.valtersit.com/api/v1  (Bearer; ada sandbox demo key publik).
      CVE feed  : cvss, epss, cisa_kev, has_exploit, has_patch, poc_url.
      IP feed   : ip, threat_type (botnet_c2/malware_distribution/scanner), country, asn.
  * ProjectDiscovery Leaks — https://api.projectdiscovery.io/v1/leaks/*  (PUBLIK, tanpa key).
      Statistik kebocoran kredensial per domain: employees/customers/devices, timeline,
      top url, negara korban — deteksi "kredensial organisasi bocor" real-time.

Semua dipanggil dengan cache singkat + timeout ketat; bila satu sumber mati, panel lain
tetap hidup (defensive: radar tak boleh blank saat demo). Setiap pemanggilan diaudit.
"""
from __future__ import annotations

import os
import time

import httpx

from . import events

VIT_BASE = "https://api.valtersit.com/api/v1"
PDCP_BASE = "https://api.projectdiscovery.io/v1"
TIMEOUT = 15.0
CACHE_TTL = 180.0  # detik — feed berubah tiap jam; cache singkat cukup & hemat kuota
_cache: dict[str, tuple[float, dict]] = {}

# Sandbox demo key publik (tertera di panduan resmi ValtersIT) — bisa diganti key berbayar
# lewat env VIT_API_KEY. Bila kosong, kita pakai sandbox agar demo tetap hidup.
VIT_KEY = os.environ.get("VIT_API_KEY", "") or "vit_sandbox_free_demo_key_2026"


def _cached(key: str, fn):
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < CACHE_TTL:
        return hit[1]
    out = fn()
    _cache[key] = (now, out)
    return out


def _vit_headers() -> dict:
    return {"Authorization": f"Bearer {VIT_KEY}", "Accept": "application/json"}


def _cve_row(c: dict) -> dict:
    return {
        "cve": c.get("cve_id") or c.get("cve") or "",
        "vendor": c.get("vendor") or "",
        "product": c.get("product") or "",
        "cvss": c.get("cvss"),
        "epss": c.get("epss"),
        "kev": bool(c.get("cisa_kev")),
        "has_exploit": bool(c.get("has_exploit")),
        "has_patch": bool(c.get("has_patch")),
        "poc_url": c.get("poc_url") or "",
        "summary": (c.get("summary") or c.get("description") or "")[:220],
        "published": c.get("published") or c.get("published_at") or "",
    }


def cve_feed(cvss_min: float = 7.0, only_exploit: bool = True, only_unpatched: bool = False,
             limit: int = 40) -> dict:
    """0-day radar: CVE berdampak tinggi, diprioritaskan yang SUDAH ada exploit
    (dan opsional yang BELUM ada patch). Disertai EPSS & status CISA KEV."""

    def _go():
        params = {"cvss_min": cvss_min, "limit": limit}
        if only_exploit:
            params["has_exploit"] = "true"
        if only_unpatched:
            params["has_patch"] = "false"
        r = httpx.get(f"{VIT_BASE}/cve", params=params, headers=_vit_headers(), timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()
        rows = [_cve_row(c) for c in (d.get("data") or [])]
        # urutkan: KEV dulu, lalu EPSS, lalu CVSS — yang paling mungkin dieksploitasi di depan
        rows.sort(key=lambda x: (not x["kev"], -(x["epss"] or 0), -(x["cvss"] or 0)))
        return {"ok": True, "total": d.get("total_count"), "count": len(rows),
                "credits_remaining": d.get("credits_remaining"), "results": rows,
                "source": "valtersit", "sandbox": VIT_KEY.startswith("vit_sandbox")}

    try:
        return _cached(f"cve:{cvss_min}:{only_exploit}:{only_unpatched}:{limit}", _go)
    except httpx.HTTPStatusError as e:
        events.audit("radar", "CVE_ERR", f"HTTP {e.response.status_code}")
        return {"ok": False, "error": f"valtersit HTTP {e.response.status_code}", "results": []}
    except Exception as e:
        events.audit("radar", "CVE_ERR", f"{type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "results": []}


ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


def threat_ip_feed(threat_type: str = "", limit: int = 60) -> dict:
    """IP jahat yang sedang aktif. Gabungan dua sumber gratis:
      * AbuseIPDB blacklist — IP paling banyak dilaporkan (butuh ABUSEIPDB_API_KEY, free tier).
      * ThreatFox (abuse.ch) — botnet C2 & malware IOC terbaru, TANPA key.
    Mengembalikan gabungan; bila satu sumber gagal, sumber lain tetap tampil."""

    def _abuseipdb():
        if not ABUSEIPDB_KEY:
            return [], "no-key"
        r = httpx.get("https://api.abuseipdb.com/api/v2/blacklist",
                      params={"confidenceMinimum": 90, "limit": limit},
                      headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"}, timeout=TIMEOUT)
        r.raise_for_status()
        rows = [{"ip": x.get("ipAddress"), "type": "reported-abuse",
                 "country": x.get("countryCode") or "", "asn": "",
                 "cve": "", "confidence": x.get("abuseConfidenceScore"),
                 "last_seen": x.get("lastReportedAt") or "", "src": "abuseipdb"}
                for x in (r.json().get("data") or [])]
        return rows, "abuseipdb"

    def _threatfox():
        # abuse.ch mewajibkan Auth-Key (gratis, daftar akun abuse.ch). Tanpa key → 401.
        key = os.environ.get("THREATFOX_AUTH_KEY", "")
        if not key:
            raise RuntimeError("no-auth-key")
        body = {"query": "get_iocs", "days": 1}
        r = httpx.post(THREATFOX_URL, json=body, headers={"Auth-Key": key}, timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()
        rows = []
        for it in (d.get("data") or [])[:limit]:
            ioc = (it.get("ioc_value") or "").split(":")[0]  # buang port bila ada
            rows.append({"ip": ioc, "type": it.get("threat_type") or "malware",
                         "country": "", "asn": "", "cve": "",
                         "confidence": it.get("confidence_level"),
                         "last_seen": it.get("last_seen") or "",
                         "malware": it.get("malware_printable") or it.get("malware") or "",
                         "src": "threatfox"})
        return rows, "threatfox"

    def _go():
        rows, srcs, errs = [], [], []
        for fn in (_threatfox, _abuseipdb):
            try:
                r, s = fn()
                if r:
                    rows.extend(r)
                    srcs.append(s)
            except Exception as e:
                errs.append(f"{fn.__name__}: {type(e).__name__}")
        # dedup by ip, pertahankan confidence tertinggi
        seen: dict[str, dict] = {}
        for x in rows:
            ip = x.get("ip")
            if not ip:
                continue
            if ip not in seen or (x.get("confidence") or 0) > (seen[ip].get("confidence") or 0):
                seen[ip] = x
        out = sorted(seen.values(), key=lambda x: -(x.get("confidence") or 0))[:limit]
        return {"ok": bool(out), "count": len(out), "results": out,
                "sources": srcs, "errors": errs,
                "source": "abuseipdb+threatfox"}

    try:
        return _cached(f"ip:{threat_type}:{limit}", _go)
    except Exception as e:
        events.audit("radar", "IP_ERR", f"{type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "results": []}


def leak_radar(domain: str) -> dict:
    """Kebocoran kredensial sebuah domain (PDCP, endpoint PUBLIK tanpa key).
    Mengembalikan statistik + ringkasan yang aman ditampilkan (kredensial tetap termask)."""
    domain = (domain or "").strip().lower()
    if not domain or " " in domain:
        return {"ok": False, "error": "domain tidak valid"}

    def _go():
        r = httpx.get(f"{PDCP_BASE}/leaks/stats/domain", params={"domain": domain}, timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()

        # PDCP membungkus tiap count sebagai list-of-dict dg inner key spesifik,
        # mis: leak_employees_count=[{"employees":17}]. Baca inner key yang tepat.
        def _num(field, inner):
            v = d.get(field)
            if isinstance(v, list) and v and isinstance(v[0], dict):
                return v[0].get(inner) or 0
            if isinstance(v, (int, float)):
                return v
            return 0

        timeline = d.get("leak_employees_timeline") or d.get("leak_customers_timeline") or []
        countries = [c.get("Country") or c.get("country") for c in (d.get("leak_country_stats") or [])]
        top_urls = []
        for u in (d.get("top_used_urls_by_employees") or [])[:8]:
            top_urls.append(u.get("url") or u.get("URL") or "")
        # contoh kredensial TETAP termask seperti apa adanya dari API (tidak kita unmask)
        samples = []
        for s in (d.get("employees_sample_data") or d.get("customers_sample_data") or [])[:8]:
            samples.append({"date": s.get("log_date"), "url": s.get("url"),
                            "username": s.get("username"), "password": s.get("password")})
        return {"ok": True, "domain": domain,
                "employees": _num("leak_employees_count", "employees"),
                "customers": _num("leak_customers_count", "customers"),
                "devices": _num("leak_devices_count", "devices"),
                "combolist": _num("combolist_exposure", "combolist_exposure"),
                "countries": [c for c in countries if c][:12],
                "top_urls": [u for u in top_urls if u],
                "timeline": timeline[-14:] if isinstance(timeline, list) else [],
                "samples": samples, "source": "projectdiscovery (public)"}

    try:
        return _cached(f"leak:{domain}", _go)
    except httpx.HTTPStatusError as e:
        events.audit("radar", "LEAK_ERR", f"{domain} HTTP {e.response.status_code}")
        return {"ok": False, "error": f"pdcp HTTP {e.response.status_code}", "domain": domain}
    except Exception as e:
        events.audit("radar", "LEAK_ERR", f"{domain} {type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "domain": domain}
