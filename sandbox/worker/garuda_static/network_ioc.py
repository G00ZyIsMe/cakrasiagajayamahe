"""Network indicator extraction — hardcoded IP/domain/URL/C2/DoH from binary bytes.

Scans raw bytes (not just printable strings) for network artifacts. Classifies
public vs private IPs, suspicious TLDs, DoH endpoints, onion addresses. Also
extracts what plain IP scanning misses:
  - explicit ports (IP:4444, host:31337) matched against known C2/backdoor ports
  - beacon/gate URI paths (/gate.php, /checkin, /bot, /submit) from URLs + raw strings
  - defanged indicators (hxxp://, evil[.]com) — malware ships these to evade IOC feeds
  - IPv6 literals and credential-in-URI (user:pass@host) exfil/proxy artifacts
These are C2/exfil candidates — the 'koneksi masuk & keluar ke IP mana saja' the
operator needs.
"""
import ipaddress
import re
from .limits import AnalysisLimits, DEFAULT

_IPV4 = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(rb"\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
# Bound label repetition to prevent quadratic retries on dotted garbage.
# Old pattern `(?:LBL\.)+TLD` backtracked quadratically on dotted garbage (DoS).
_LBL = rb'[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?'
_TLD = rb'[a-z]{2,24}'
_DOMAIN = re.compile(rb'\b' + _LBL + rb'(?:\.' + _LBL + rb'){0,6}\.' + _TLD + rb'\b', re.I)
_URL = re.compile(rb"https?://[^\s\x00-\x1f\"'<>]{4,200}", re.I)
_ONION = re.compile(rb"\b[a-z2-7]{16,56}\.onion\b", re.I)
_DOH = re.compile(rb"https://[^\s\x00]+/dns-query", re.I)
# defanged forms malware authors embed so static IOC scrapers miss them
_DEFANG_URL = re.compile(rb"hxxps?://[^\s\x00-\x1f\"'<>]{4,200}", re.I)
_DEFANG_DOT = re.compile(rb"\b(?:[a-z0-9\-]{1,63}\[\.\])+(?:[a-z]{2,24})\b", re.I)
# host:port — IPv4 literal OR dotted domain, then :port. ReDoS-safe label-bounded
# form (same shape as _DOMAIN); bare "host:80" (no dot) is intentionally not
# matched to avoid pathological backtracking on dotted/alnum garbage.
_HOSTPORT = re.compile(rb"\b((?:\d{1,3}\.){3}\d{1,3}|" + _LBL + rb"(?:\." + _LBL + rb"){0,6}\.[a-z]{2,24}):(\d{1,5})\b", re.I)
# beacon/gate paths inside URLs and raw strings (C2 check-in endpoints)
_BEACON_PATH = re.compile(rb"/(?:gate|panel|checkin|check_in|beacon|bot|bots|submit|"
                          rb"upload|gate\.php|index\.php\?|api/v[0-9]+/(?:task|cmd|job)|"
                          rb"heartbeat|register|phone_home)[\w./?=&%\-]{0,80}", re.I)
# credential embedded in URI — proxy auth / exfil creds baked into the binary
# Bound scheme length to prevent quadratic retries before a missing ://.
_CRED_URI = re.compile(rb"\b[a-z][a-z0-9+.\-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{1,64}@[a-z0-9][a-z0-9.\-]{1,100}\b", re.I)

_SUSPICIOUS_TLD = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "pw", "cc", "su",
                   "onion", "bit", "bazar", "coin"}
_DOH_PROVIDERS = {"cloudflare-dns.com", "dns.google", "mozilla.cloudflare-dns.com",
                  "dns.quad9.net", "doh.opendns.com"}
# ports with a long history as default C2/backdoor listeners (Metasploit, Cobalt
# Strike, Mirai, IRC-based botnets, common reverse shells). A hardcoded binary
# referencing one of these is a strong beacon signal, not proof by itself.
_C2_PORTS = {4444: "metasploit/reverse-shell default", 5555: "android adb / android rat",
             31337: "back orifice / 'elite' backdoor", 6667: "irc botnet c2",
             6697: "irc-tls botnet c2", 1337: "generic backdoor", 12345: "netbus",
             27374: "subseven", 54283: "subseven", 9001: "tor orport / misc rat",
             9050: "tor socks proxy", 8080: "alt-http c2/proxy", 8443: "alt-https c2",
             4433: "alt-https c2", 53: "dns tunnel / raw dns c2", 2222: "alt-ssh backdoor"}


def _classify_ip(ip: str) -> dict:
    try:
        a = ipaddress.ip_address(ip)
        return {"ip": ip, "scope": ("private" if a.is_private else
                                    "loopback" if a.is_loopback else
                                    "reserved" if a.is_reserved else
                                    "multicast" if a.is_multicast else "public"),
                "version": a.version}
    except ValueError:
        return {"ip": ip, "scope": "invalid", "version": 0}


def analyze(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    ipv4, ipv6, domains, urls = set(), set(), set(), set()
    onions, doh, defanged = set(), set(), set()
    hostports, beacon_paths, cred_uris = {}, set(), set()

    for m in _IPV4.finditer(data):
        s = m.group().decode()
        c = _classify_ip(s)
        if c["scope"] != "invalid":
            ipv4.add((s, c["scope"]))
        if len(ipv4) >= 200:
            break
    for m in _IPV6.finditer(data):
        s = m.group().decode("ascii", "replace")
        if "::" in s or s.count(":") >= 2:
            c = _classify_ip(s)
            if c["scope"] not in ("invalid",):
                ipv6.add((s, c["scope"]))
        if len(ipv6) >= 100:
            break
    for m in _URL.finditer(data):
        urls.add(m.group().decode("utf-8", "replace")[:200])
        if len(urls) >= 100:
            break
    for m in _DEFANG_URL.finditer(data):
        u = m.group().decode("utf-8", "replace")[:200]
        # refang fully (hxxp→http, [.]→.) so downstream tooling pivots on the real IOC
        defanged.add(u.replace("hxxp", "http", 1).replace("[.]", "."))
        if len(defanged) >= 50:
            break
    for m in _DEFANG_DOT.finditer(data):
        d = m.group().decode("utf-8", "replace")[:100]
        defanged.add(d.replace("[.]", "."))
        if len(defanged) >= 50:
            break
    for m in _ONION.finditer(data):
        onions.add(m.group().decode()[:60])
        if len(onions) >= 50:
            break
    for m in _DOH.finditer(data):
        doh.add(m.group().decode("utf-8", "replace")[:200])
        if len(doh) >= 50:
            break
    for m in _CRED_URI.finditer(data):
        cred_uris.add(m.group().decode("utf-8", "replace")[:160])
        if len(cred_uris) >= 30:
            break
    for m in _HOSTPORT.finditer(data):
        host = m.group(1).decode("ascii", "replace")
        port = int(m.group(2))
        if not (0 < port <= 65535):
            continue
        if port in _C2_PORTS or port >= 1024:
            hostports[f"{host}:{port}"] = {"host": host, "port": port,
                                           "known_c2": port in _C2_PORTS,
                                           "note": _C2_PORTS.get(port, "ephemeral/high port")}
        if len(hostports) >= 150:
            break
    for m in _BEACON_PATH.finditer(data):
        p = m.group().decode("utf-8", "replace")[:120]
        if len(p) > 3:
            beacon_paths.add(p)
        if len(beacon_paths) >= 60:
            break
    for m in _DOMAIN.finditer(data):
        d = m.group().decode("utf-8", "replace").lower()
        if len(d) > 4 and not d.endswith((".png", ".jpg", ".css", ".js", ".so", ".h")):
            domains.add(d[:100])
        if len(domains) >= 200:
            break

    pub_ips = sorted(ip for ip, sc in ipv4 if sc == "public")
    priv_ips = sorted(ip for ip, sc in ipv4 if sc == "private")
    pub_ipv6 = sorted(ip for ip, sc in ipv6 if sc == "public")
    # any routable-or-ULA v6 literal is IOC-relevant; docs ranges still mark intent
    all_ipv6 = sorted(ip for ip, sc in ipv6)
    susp_domains = sorted(d for d in domains if d.rsplit(".", 1)[-1] in _SUSPICIOUS_TLD)
    doh_susp = sorted(d for d in doh if not any(p in d for p in _DOH_PROVIDERS))
    c2_port_hits = sorted(h for h, v in hostports.items() if v["known_c2"])

    indicators = []
    if onions:
        indicators.append({"type": "onion", "severity": "high",
                           "detail": f"{len(onions)} onion address(es) — likely C2/exfil"})
    if doh_susp:
        indicators.append({"type": "doh", "severity": "high",
                           "detail": f"non-standard DoH endpoint: {doh_susp[0]}"})
    if cred_uris:
        indicators.append({"type": "credential-uri", "severity": "high",
                           "detail": f"{len(cred_uris)} credential-in-URI — hardcoded creds/exfil auth"})
    if c2_port_hits:
        indicators.append({"type": "known-c2-port", "severity": "high",
                           "detail": f"known C2 port(s): {', '.join(c2_port_hits[:5])}"})
    if beacon_paths:
        indicators.append({"type": "beacon-path", "severity": "medium",
                           "detail": f"{len(beacon_paths)} beacon/gate URI path(s) e.g. {sorted(beacon_paths)[0]}"})
    if defanged:
        indicators.append({"type": "defanged-ioc", "severity": "medium",
                           "detail": f"{len(defanged)} defanged indicator(s) — author hid C2 from IOC feeds"})
    if susp_domains:
        indicators.append({"type": "suspicious-tld", "severity": "medium",
                           "detail": f"{len(susp_domains)} suspicious-TLD domain(s)"})
    if pub_ips:
        indicators.append({"type": "hardcoded-ip", "severity": "medium",
                           "detail": f"{len(pub_ips)} hardcoded public IP(s) — possible C2"})

    return {
        "status": "ok",
        "public_ips": pub_ips[:50], "private_ips": priv_ips[:50],
        "public_ipv6": pub_ipv6[:50], "all_ipv6": all_ipv6[:50],
        "domains": sorted(domains)[:100], "urls": sorted(urls)[:100],
        "onion": sorted(onions)[:50], "doh": sorted(doh)[:50],
        "defanged": sorted(defanged)[:50],
        "host_ports": hostports, "known_c2_ports": c2_port_hits,
        "beacon_paths": sorted(beacon_paths)[:60],
        "credential_uris": sorted(cred_uris)[:30],
        "suspicious_domains": susp_domains[:50],
        "indicators": indicators,
        "note": "hardcoded network artifacts = where this binary wants to connect",
    }
