"""0-Day Radar v2 — agregator multi-source untuk intel kerentanan yang mendalam.

Bedanya dengan radar.py (v1, minimalis): v2 MEMPERKAYA setiap CVE dengan banyak sumber
gratis sekaligus, lalu mengkategorikannya agar operator langsung paham "ini apa & siapa
yang diserang":

  Sumber (semua gratis / free-tier, tanpa key mahal):
    * NVD API 2.0        — detail resmi: CVSS vector, CWE, CPE (vendor/produk), referensi.
    * CISA KEV           — daftar CVE yang TERBUKTI dieksploitasi di liar (flag kev=True).
    * Exploit-DB (CSV)   — public exploit terverifikasi; dipetakan via kolom `aliases` (CVE).
    * GitHub Search      — repo PoC terbaru untuk CVE tsb (diurut by pushed = paling fresh).
    * ValtersIT          — EPSS (probabilitas eksploitasi) bila key/sandbox tersedia.

  Kategorisasi otomatis:
    * vendor  — dari CPE NVD (mis. fortinet, microsoft, cyberpanel, linux).
    * jenis   — dari CWE + kata kunci deskripsi (RCE, privilege-escalation, SQLi, XSS, dsb).

Falsafah tetap "hemat duid": feed besar (EDB 47k baris, KEV 1.7k) di-cache di memori &
didownload ulang hanya bila basi (TTL), agar panel responsif & tak boros bandwidth.
Setiap panggilan diaudit; kegagalan satu sumber tak menjatuhkan panel lain.
"""
from __future__ import annotations

import concurrent.futures as _cf
import csv
import io
import os
import re
import time

import httpx

from . import events

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
GH_SEARCH = "https://api.github.com/search/repositories"
TIMEOUT = 20.0
UA = {"User-Agent": "CakraSiaga-radar/2.0", "Accept": "application/json"}

# ── cache memori (TTL) ──────────────────────────────────────────────────────
_cache: dict[str, tuple[float, object]] = {}
TTL_FEED = 3600.0     # EDB CSV & KEV — jarang berubah drastis, cache 1 jam
TTL_NVD = 1800.0      # detail CVE
TTL_GH = 900.0        # PoC github — mau fresh


def _cget(key: str, ttl: float):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    return None


def _cset(key: str, val):
    _cache[key] = (time.time(), val)
    return val


# ── CISA KEV ────────────────────────────────────────────────────────────────
def _kev_set() -> set[str]:
    got = _cget("kev", TTL_FEED)
    if got is not None:
        return got
    try:
        r = httpx.get(KEV_URL, headers=UA, timeout=TIMEOUT)
        r.raise_for_status()
        ids = {v.get("cveID") for v in r.json().get("vulnerabilities", [])}
        events.audit("radar2", "KEV_OK", f"{len(ids)} ids")
        return _cset("kev", ids)
    except Exception as e:
        events.audit("radar2", "KEV_ERR", f"{type(e).__name__}")
        return _cset("kev", set())


# ── Exploit-DB: peta CVE -> daftar exploit ──────────────────────────────────
def _edb_map() -> dict[str, list[dict]]:
    got = _cget("edb", TTL_FEED)
    if got is not None:
        return got
    m: dict[str, list[dict]] = {}
    try:
        r = httpx.get(EDB_CSV, headers=UA, timeout=40.0)
        r.raise_for_status()
        reader = csv.DictReader(io.StringIO(r.text))
        for row in reader:
            # kolom `codes` & `aliases` memuat CVE seperti "CVE-2024-21762"
            blob = " ".join(filter(None, [row.get("aliases", ""), row.get("codes", "")]))
            for cve in re.findall(r"CVE-\d{4}-\d{4,7}", blob, flags=re.I):
                cve = cve.upper()
                m.setdefault(cve, []).append({
                    "edb_id": row.get("id"),
                    "desc": (row.get("description") or "")[:140],
                    "type": row.get("type") or "",
                    "platform": row.get("platform") or "",
                    "verified": row.get("verified") == "1",
                    "date": row.get("date_published") or "",
                    "url": f"https://www.exploit-db.com/exploits/{row.get('id')}",
                })
        events.audit("radar2", "EDB_OK", f"{len(m)} cve terpetakan")
    except Exception as e:
        events.audit("radar2", "EDB_ERR", f"{type(e).__name__}")
    return _cset("edb", m)


# ── NVD detail per CVE ──────────────────────────────────────────────────────
def _nvd_detail(cve: str) -> dict:
    key = f"nvd:{cve}"
    got = _cget(key, TTL_NVD)
    if got is not None:
        return got
    out: dict = {}
    try:
        r = httpx.get(NVD_BASE, params={"cveId": cve}, headers=UA, timeout=TIMEOUT)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        if not vulns:
            return _cset(key, out)
        c = vulns[0].get("cve", {})
        # CVSS (utamakan v3.1, lalu v3.0, lalu v2)
        metrics = c.get("metrics", {})
        cvss = None
        vector = ""
        for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(mk) or []
            if arr:
                d = arr[0].get("cvssData", {})
                cvss = d.get("baseScore")
                vector = d.get("vectorString", "")
                break
        # CWE
        cwes = []
        for w in c.get("weaknesses", []):
            for desc in w.get("description", []):
                if desc.get("value", "").startswith("CWE"):
                    cwes.append(desc["value"])
        # CPE → vendor/produk + RENTANG VERSI RENTAN (kunci validasi cerdas: bandingkan
        # versi terinstall di node dengan rentang ini, bukan tebak keyword)
        vendors, products, ranges = set(), set(), []
        for cfg in c.get("configurations", []) or []:
            for node in cfg.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    parts = (m.get("criteria") or "").split(":")
                    if len(parts) >= 6:
                        vendors.add(parts[3])
                        products.add(parts[4])
                        rng = {"product": parts[4], "vendor": parts[3]}
                        if m.get("versionStartIncluding"):
                            rng["from"] = m["versionStartIncluding"]
                        if m.get("versionEndExcluding"):
                            rng["to_excl"] = m["versionEndExcluding"]
                        if m.get("versionEndIncluding"):
                            rng["to_incl"] = m["versionEndIncluding"]
                        if parts[5] not in ("*", "-"):
                            rng["exact"] = parts[5]
                        if len(rng) > 2:  # ada info versi (bukan cuma produk)
                            ranges.append(rng)
        refs = [{"url": x.get("url"), "tags": x.get("tags", [])} for x in c.get("references", [])]
        out = {
            "cve": cve,
            "cvss": cvss, "vector": vector, "cwes": cwes,
            "vendors": sorted(vendors), "products": sorted(products),
            "affected_versions": ranges[:15],  # rentang versi rentan untuk reasoning
            "description": next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), ""),
            "published": c.get("published", ""), "lastModified": c.get("lastModified", ""),
            "references": refs[:12],
        }
    except Exception as e:
        events.audit("radar2", "NVD_ERR", f"{cve} {type(e).__name__}")
    return _cset(key, out)


# ── GitHub PoC untuk CVE — MULTI-QUERY agar paten ──────────────────────────
# Satu query saja sering melewatkan PoC bagus. Kita gabungkan beberapa query yang
# menangkap pola penamaan berbeda, lalu dedup & rangking (stars + kesegaran).
def _gh_search(query: str, sort: str, per_page: int) -> list[dict]:
    r = httpx.get(GH_SEARCH, params={"q": query, "sort": sort, "order": "desc",
                                     "per_page": per_page}, headers=UA, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json().get("items") or []


def _fresh_bonus(pushed: str) -> int:
    """Bobot kesegaran 0-40: PoC yang baru di-push (potensi 0-day segar) dapat nilai tambah."""
    try:
        from datetime import date
        y, m, d = (int(x) for x in (pushed or "1970-01-01").split("-"))
        age = (date.today() - date(y, m, d)).days
        if age <= 30:
            return 40
        if age <= 180:
            return 20
        if age <= 365:
            return 8
    except Exception:
        pass
    return 0


def _github_poc(cve: str, per_page: int = 10) -> list[dict]:
    """Kumpulkan PoC GitHub via multi-query (pola penamaan beda), dedup, lalu rangking
    gabungan kualitas (stars) + kesegaran (baru di-push) agar tak melewatkan PoC bagus."""
    key = f"gh2:{cve}"
    got = _cget(key, TTL_GH)
    if got is not None:
        return got
    queries = [
        (f"{cve} poc OR exploit", "stars"),
        (f"{cve}", "updated"),
        (f"{cve} proof of concept", "stars"),
        (f"{cve} in:name,description", "updated"),
    ]
    seen: dict[str, dict] = {}
    for q, sort in queries:
        try:
            for it in _gh_search(q, sort, per_page):
                fn = it.get("full_name")
                if not fn:
                    continue
                stars = it.get("stargazers_count") or 0
                cur = seen.get(fn)
                if cur is None or stars > (cur.get("stars") or 0):
                    seen[fn] = {
                        "repo": fn, "url": it.get("html_url"), "stars": stars,
                        "pushed": (it.get("pushed_at") or "")[:10],
                        "desc": (it.get("description") or "")[:140],
                        "forks": it.get("forks_count") or 0, "lang": it.get("language") or "",
                    }
        except Exception:
            continue  # satu query gagal tak menghentikan kombinasi lain
    rows = sorted(seen.values(),
                  key=lambda x: (x.get("stars") or 0) * 2 + _fresh_bonus(x.get("pushed")),
                  reverse=True)
    return _cset(key, rows[: per_page * 2])


# ── kategorisasi jenis serangan dari CWE + deskripsi ───────────────────────
_PATTERNS = [
    ("RCE", [r"\brce\b", r"remote code execution", r"command injection", r"code execution"], ["CWE-78", "CWE-94", "CWE-77"]),
    ("privilege-escalation", [r"privilege escalation", r"elevation of privilege", r"\bprivesc\b", r"local privilege"], ["CWE-269", "CWE-250"]),
    ("SQLi", [r"sql injection", r"\bsqli\b"], ["CWE-89"]),
    ("XSS", [r"cross-site scripting", r"\bxss\b"], ["CWE-79"]),
    ("auth-bypass", [r"authentication bypass", r"auth bypass", r"improper authentication"], ["CWE-287", "CWE-306"]),
    ("path-traversal", [r"path traversal", r"directory traversal", r"\blfi\b", r"\brfi\b"], ["CWE-22", "CWE-98"]),
    ("SSRF", [r"server-side request forgery", r"\bssrf\b"], ["CWE-918"]),
    ("deserialization", [r"deserialization", r"unserialize"], ["CWE-502"]),
    ("info-leak", [r"information disclosure", r"sensitive information", r"exposure"], ["CWE-200", "CWE-532"]),
    ("buffer-overflow", [r"buffer overflow", r"heap overflow", r"stack overflow", r"out-of-bounds"], ["CWE-787", "CWE-120", "CWE-125"]),
    ("DoS", [r"denial of service", r"\bdos\b"], ["CWE-400"]),
    ("file-upload", [r"file upload", r"unrestricted upload"], ["CWE-434"]),
]


def _categorize(cwes: list[str], desc: str) -> str:
    text = (desc or "").lower()
    for label, kws, cwe_ids in _PATTERNS:
        if any(c in cwes for c in cwe_ids):
            return label
        if any(re.search(k, text) for k in kws):
            return label
    return "lainnya"


def _enrich(cve: str, want_poc: bool = True) -> dict:
    """Enrichment penuh satu CVE: NVD + KEV + EDB + GitHub + ValtersIT web + kategori."""
    det = _nvd_detail(cve)
    edb = _edb_map().get(cve, [])
    poc = _github_poc(cve) if want_poc else []
    kev = cve in _kev_set()
    cat = _categorize(det.get("cwes", []), det.get("description", ""))
    vendor = det.get("vendors", [])
    vit = vit_cve_detail(cve) if want_poc else {}
    return {
        **det,
        "cve": cve,
        "kev": kev,
        "category": cat,
        "vendor": vendor[0] if vendor else (det.get("vendors") or ["?"])[0] if det.get("vendors") else "",
        "exploitdb": edb,
        "github_poc": poc,
        "exploit_count": len(edb) + len(poc),
        "vit": vit,  # ValtersIT tak menimpa NVD bila NVD kosong (fallback via `or` di bawah)
        "description": det.get("description") or vit.get("description", ""),
        "vector": det.get("vector") or vit.get("vector", ""),
    }


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def cve_detail(cve: str) -> dict:
    """Smart search: bila input persis CVE → enrich penuh; bila keyword bebas
    (mis. 'copy-fail', 'dirty pipe', 'weblogic') → keyword_search lintas sumber."""
    q = (cve or "").strip()
    if not q:
        return {"ok": False, "error": "query kosong"}
    m = _CVE_RE.search(q)
    if m:
        cid = m.group(0).upper()
        events.audit("radar2", "CVE_DETAIL", cid)
        try:
            return {"ok": True, "mode": "cve", "result": _enrich(cid, want_poc=True)}
        except Exception as e:
            return {"ok": False, "error": str(e)}
    events.audit("radar2", "KEYWORD", q)
    return keyword_search(q)


def keyword_search(q: str, per_page: int = 14) -> dict:
    """Cari keyword BEBAS lintas sumber & gabungkan:
      * GitHub repo (multi-sort: stars + updated) — PoC/scanner bernama keyword tsb.
      * Exploit-DB lokal — grep keyword di deskripsi/aliases/tags 47k exploit.
      * NVD keywordSearch — CVE resmi yang cocok.
    Setiap CVE yang ketemu dipermak KEV (flag sedang-dieksploitasi)."""
    out: dict = {"ok": True, "mode": "keyword", "query": q,
                 "github": [], "exploitdb": [], "nvd": [], "cves": []}
    qlow = q.lower()
    seen: dict[str, dict] = {}  # GitHub: dedup by repo
    for sort in ("stars", "updated"):
        try:
            for it in _gh_search(q, sort, per_page):
                fn = it.get("full_name")
                if not fn:
                    continue
                stars = it.get("stargazers_count") or 0
                cur = seen.get(fn)
                if cur is None or stars > (cur.get("stars") or 0):
                    seen[fn] = {"repo": fn, "url": it.get("html_url"), "stars": stars,
                                "pushed": (it.get("pushed_at") or "")[:10],
                                "desc": (it.get("description") or "")[:140],
                                "forks": it.get("forks_count") or 0, "lang": it.get("language") or ""}
        except Exception:
            continue
    gh = sorted(seen.values(), key=lambda x: (x.get("stars") or 0) * 2 + _fresh_bonus(x.get("pushed")), reverse=True)
    out["github"] = gh[:per_page]
    try:  # Exploit-DB lokal: grep keyword
        for cve, exps in _edb_map().items():
            for e in exps:
                if qlow in (e["desc"] + " " + cve).lower():
                    ee = dict(e); ee["cve"] = cve
                    out["exploitdb"].append(ee)
                    break
            if len(out["exploitdb"]) >= per_page:
                break
    except Exception:
        pass
    try:  # NVD keywordSearch → CVE resmi
        r = httpx.get(NVD_BASE, params={"keywordSearch": q, "resultsPerPage": 8}, headers=UA, timeout=TIMEOUT)
        r.raise_for_status()
        kev = _kev_set()
        for v in (r.json().get("vulnerabilities") or []):
            c = v.get("cve", {})
            cid = c.get("id", "")
            desc = next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            m = (c.get("metrics", {}).get("cvssMetricV31") or c.get("metrics", {}).get("cvssMetricV30") or [{}])
            out["nvd"].append({"cve": cid, "cvss": (m[0].get("cvssData", {}) or {}).get("baseScore"),
                               "kev": cid in kev, "desc": desc[:160]})
    except Exception:
        pass
    cves = set(out["cves"])  # CVE unik utk lompat ke detail
    for x in out["github"]:
        for c in _CVE_RE.findall((x["repo"] + " " + x.get("desc", ""))):
            cves.add(c.upper())
    for x in out["exploitdb"]:
        cves.add(x["cve"].upper())
    for x in out["nvd"]:
        cves.add(x["cve"].upper())
    out["cves"] = sorted(cves)
    out["total"] = len(out["github"]) + len(out["exploitdb"]) + len(out["nvd"])
    events.audit("radar2", "KEYWORD_OK", f"{q} → {out['total']} hasil, {len(cves)} cve")
    return out


def feed(days: int = 14, category: str = "", vendor: str = "", limit: int = 30) -> dict:
    """Feed 0-day terkurasi: ambil CVE terbaru dari KEV (pasti dieksploitasi) +
    perkaya NVD/EDB/GitHub, lalu bisa difilter kategori/vendor. KEV dipakai sebagai
    kurator 'paling berbahaya sekarang' karena 100% gratis & rajin update."""
    try:
        limit = max(1, min(int(limit or 30), 100))
        kev_ids = list(_kev_set())
        # ambil N kev terbaru berdasar urutan KEV (catalog diurut rilis terbaru di depan)
        kev_ids = kev_ids[: limit * 2]
        # Enrichment NVD/EDB paralel: sebelumnya serial (60 CVE = 60 round-trip).
        with _cf.ThreadPoolExecutor(max_workers=8) as ex:
            enriched = list(ex.map(lambda c: _enrich(c, want_poc=False), kev_ids))
        rows = []
        for e in enriched:
            if not e.get("cve"):
                continue
            if category and e["category"] != category:
                continue
            if vendor and vendor.lower() not in (e.get("vendor", "") + " " + " ".join(e.get("products", []))).lower():
                continue
            rows.append(e)
            if len(rows) >= limit:
                break
        # kategori & vendor unik utk filter UI
        cats = sorted({r["category"] for r in rows})
        vendors = sorted({r.get("vendor") for r in rows if r.get("vendor")})
        return {"ok": True, "count": len(rows), "results": rows,
                "categories": cats, "vendors": vendors, "kev_total": len(kev_ids)}
    except Exception as e:
        events.audit("radar2", "FEED_ERR", f"{type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "results": []}


def poc_fresh(per_page: int = 20) -> dict:
    """Radar 'rajin update': repo PoC CVE yang PALING BARU di-push ke GitHub.
    Ini mendeteksi exploit 0-day yang baru dirilis komunitas sebelum masuk KEV/NVD."""
    got = _cget("gh_fresh", TTL_GH)
    if got is not None:
        return got
    rows: list[dict] = []
    try:
        r = httpx.get(GH_SEARCH, params={"q": "CVE poc exploit", "sort": "updated",
                                         "order": "desc", "per_page": per_page},
                      headers=UA, timeout=TIMEOUT)
        r.raise_for_status()
        for it in (r.json().get("items") or []):
            name = it.get("full_name", "")
            m = re.search(r"CVE-\d{4}-\d{4,7}", (name + " " + (it.get("description") or "")), re.I)
            rows.append({
                "repo": name, "url": it.get("html_url"),
                "cve": m.group(0).upper() if m else "",
                "stars": it.get("stargazers_count"),
                "pushed": (it.get("pushed_at") or "")[:10],
                "desc": (it.get("description") or "")[:140],
            })
        events.audit("radar2", "GH_FRESH", f"{len(rows)} repo")
        out = {"ok": True, "count": len(rows), "results": rows, "source": "github"}
        return _cset("gh_fresh", out)
    except Exception as e:
        events.audit("radar2", "GH_FRESH_ERR", f"{type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "results": []}


# ══ ValtersIT WEB scrape (www.valtersit.com — Astro, gratis tanpa key) ════════
# Situs publik valtersit.com memuat data CVE/vendor yang kaya & rajin update dalam
# HTML terstruktur (+ JSON-LD TechArticle). Kita scrape dengan hormat: cache TTL panjang,
# satu fetch per cache-miss, dan UA jelas. Endpoint API (api.valtersit.com) terpisah &
# butuh key berbayar — scraper ini menargetkan HALAMAN PUBLIK saja.
VIT_WEB = "https://www.valtersit.com"
VIT_UA = {"User-Agent": "Mozilla/5.0 (CakraSiaga-research; +defensive-ops)"}
TTL_VIT = 3600.0


def _vit_fetch(path: str) -> str:
    r = httpx.get(VIT_WEB + path, headers=VIT_UA, timeout=TIMEOUT, follow_redirects=True)
    r.raise_for_status()
    return r.text


# Vendor "hidden": /vendors/{nama} ADA & berisi CVE, tapi TIDAK tercantum di indeks /vendors/.
# Dikurasi manual per kategori; hanya yang diverifikasi merespons CVE yang disertakan.
VIT_HIDDEN_VENDORS = [
    # hosting / control panel
    "cpanel", "cyberpanel", "plesk", "webmin", "whmcs", "litespeed", "directadmin",
    "hestia", "cwp", "openlitespeed", "cloudlinux", "aaPanel", "interworx", "ispconfig",
    # webserver / proxy / app server
    "nginx", "iis", "caddy", "haproxy", "traefik", "apache-traffic-server",
    # CMS / framework / app
    "wordpress", "joomla", "drupal", "laravel", "moodle", "magento",
    # virtualisasi / container / orchestration
    "proxmox", "openstack", "kubernetes", "docker", "qemu", "rancher", "argocd", "harbor",
    # CI/CD / devops / IaC
    "jenkins", "gitea", "gogs", "ansible", "puppet", "chef", "saltstack", "sonarqube",
    # network / firewall / security appliance
    "fortinet", "pfsense", "arista", "f5", "barracuda", "sophos", "watchguard", "sonicwall",
    # monitoring / SIEM / security tooling
    "wazuh", "graylog", "icinga", "rapid7", "qualys", "fail2ban",
]


def vit_vendors(max_pages: int = 80) -> dict:
    """Daftar LENGKAP vendor = crawl paginasi /vendors/?page=N (paralel 80 page) + kurasi
    vendor hidden (hosting panel/webserver/virtualisasi yang tak tercantum indeks).
    Paginasi ValtersIT tak konsisten (halaman kosong berserakan di tengah), jadi kita crawl
    penuh sampai max_pages dan mengandalkan dedup, bukan berhenti-awal. ~850+ vendor.
    Di-cache lama (TTL_VIT); fetch paralel ~8 detik sekali per siklus cache."""
    got = _cget("vit_vendors", TTL_VIT)
    if got is not None:
        return got
    import concurrent.futures as cf

    def fetch(pg: int) -> set[str]:
        path = "/vendors/" if pg == 1 else f"/vendors/?page={pg}"
        try:
            html = _vit_fetch(path)
            return {v for v in re.findall(r'href="/vendors/([a-z0-9\-]+)/?"', html)
                    if v not in ("", "page")}
        except Exception:
            return set()
    names: set[str] = set(VIT_HIDDEN_VENDORS)
    try:
        with cf.ThreadPoolExecutor(max_workers=20) as ex:
            for vs in ex.map(fetch, range(1, max_pages + 1)):
                names |= vs
        names.discard("")
        out = {"ok": True, "count": len(names), "vendors": sorted(names)}
        events.audit("radar2", "VIT_VENDORS", f"{len(names)} vendor (incl hidden)")
        return _cset("vit_vendors", out)
    except Exception as e:
        events.audit("radar2", "VIT_VENDORS_ERR", f"{type(e).__name__}: {e}")
        return {"ok": False, "error": str(e), "vendors": []}


def vit_vendor_cves(vendor: str, limit: int = 40) -> dict:
    """CVE per vendor dari /vendors/{vendor}: parse tabel (CVE + CVSS + severity + link)."""
    vendor = (vendor or "").strip().lower()
    key = f"vit_vendor:{vendor}"
    got = _cget(key, TTL_VIT)
    if got is not None:
        return got
    try:
        html = _vit_fetch(f"/vendors/{vendor}")
        rows = []
        seen = set()
        # pola baris tabel vendor: link CVE, badge CVSS (bisa "N/A"), status patch, EPSS%, tanggal.
        for m in re.finditer(r'href="/cve/(CVE-\d{4}-\d{4,7})"', html):
            cve = m.group(1)
            if cve in seen:
                continue
            seen.add(cve)
            ctx = html[m.end(): m.end() + 900]  # jendela satu baris tabel
            sc = re.search(r'sev-badge[^>]*>\s*([\d.]+|N/A|\?)\s*([A-Z/]*)', ctx)
            cvss = None
            sev = ""
            if sc and sc.group(1) not in ("N/A", "?"):
                try:
                    cvss = float(sc.group(1))
                except ValueError:
                    cvss = None
                sev = sc.group(2)
            pm = re.search(r'(UNKNOWN / UNPATCHED|PATCHED|UNPATCHED|PATCH AVAILABLE)', ctx, re.I)
            patch = pm.group(1) if pm else ""
            em = re.search(r'([\d.]+)%', ctx)
            epss = float(em.group(1)) / 100 if em else None
            dm = re.search(r'(20\d\d-\d\d-\d\d)', ctx)
            rows.append({"cve": cve, "cvss": cvss, "severity": sev, "patch_status": patch,
                         "epss": epss, "date": dm.group(1) if dm else "",
                         "url": f"{VIT_WEB}/cve/{cve}"})
            if len(rows) >= limit:
                break
        kev = _kev_set()
        for r in rows:
            r["kev"] = r["cve"] in kev
        events.audit("radar2", "VIT_VENDOR", f"{vendor} → {len(rows)} cve")
        return _cset(key, {"ok": True, "vendor": vendor, "count": len(rows), "results": rows})
    except Exception as e:
        events.audit("radar2", "VIT_VENDOR_ERR", f"{vendor} {type(e).__name__}")
        return {"ok": False, "error": str(e), "vendor": vendor, "results": []}


def vit_cve_detail(cve: str) -> dict:
    """Detail dari /cve/{id}: JSON-LD (headline/desc/tanggal) + grep EPSS/CISA/CWE/PoC/refs."""
    cve = (cve or "").strip().upper()
    key = f"vit_cve:{cve}"
    got = _cget(key, TTL_VIT)
    if got is not None:
        return got
    out: dict = {"cve": cve}
    try:
        html = _vit_fetch(f"/cve/{cve}")
        ld = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)
        if ld:
            import json as _j
            try:
                j = _j.loads(ld.group(1))
                out["headline"] = j.get("headline", "")
                out["description"] = j.get("description", "")
                out["datePublished"] = (j.get("datePublished") or "")[:10]
                out["dateModified"] = (j.get("dateModified") or "")[:10]
            except Exception:
                pass
        out["cvss"] = (re.search(r"CVSS\s*3\.1\s*[Bb]ase\s*[Ss]core[:\s]+([\d.]+)", html) or [None, None])[1]
        out["vector"] = (re.search(r"(CVSS:3\.1/[A-Z:/]+)", html) or [None, ""])[1]
        out["epss"] = bool(re.search(r"EPSS", html))
        out["cisa_kev"] = bool(re.search(r"CISA KEV|Known Exploited", html, re.I))
        out["cwes"] = sorted(set(re.findall(r"CWE-\d+", html)))[:6]
        out["refs"] = sorted(set(re.findall(r'href="(https?://[^"]*(?:github|exploit-db|nvd|cisa)[^"]*)"', html)))[:10]
        out["url"] = f"{VIT_WEB}/cve/{cve}"
        events.audit("radar2", "VIT_CVE", cve)
        return _cset(key, out)
    except Exception as e:
        events.audit("radar2", "VIT_CVE_ERR", f"{cve} {type(e).__name__}")
        return _cset(key, {"cve": cve, "error": str(e)})
