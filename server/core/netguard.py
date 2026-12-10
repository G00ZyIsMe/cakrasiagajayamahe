"""Outgoing requests to addresses typed in by a user (M15).

Webhook and syslog targets must be public. The address is checked after DNS
resolution and the connection goes to exactly the address that was checked, so
a name that resolves differently a moment later (DNS rebinding) does not help.
Redirects are refused.

GARUDA_HUB_ALLOW: comma separated host names, addresses or networks that are
reachable anyway, e.g. "syslog.satuan.lan,10.20.0.0/16".
"""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import urllib.request

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Blocked(ValueError):
    """Target is inside our own network and not on the allowlist."""

    def __init__(self) -> None:
        super().__init__("alamat tujuan tidak diizinkan")


def _allowlist() -> tuple[set, list]:
    names, nets = set(), []
    for item in os.environ.get("GARUDA_HUB_ALLOW", "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            names.add(item.rstrip("."))
    return names, nets


def _public(ip) -> bool:
    if ip.version == 6:  # addresses that carry an IPv4 target
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and ip in _NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return _public(inner)
    # is_global is false for loopback, private, link-local (metadata), CGNAT, reserved
    return ip.is_global and not ip.is_multicast


def resolve(host: str, port: int, kind: int = socket.SOCK_STREAM) -> list[tuple]:
    """getaddrinfo() entries that may be contacted. Raises Blocked when any of
    them is internal, OSError when the name does not resolve."""
    host = str(host or "").strip().strip("[]")
    found = socket.getaddrinfo(host, int(port), type=kind)
    names, nets = _allowlist()
    if host.lower().rstrip(".") in names:
        return found
    for *_, addr in found:
        ip = ipaddress.ip_address(addr[0].split("%")[0])
        if not _public(ip) and not any(ip in n for n in nets if n.version == ip.version):
            raise Blocked()
    return found


def check_target(host: str, port: int) -> None:
    """For saving a target: refuse an internal one now. A name that does not
    resolve yet is accepted, every delivery is checked again."""
    try:
        resolve(host, port)
    except (OSError, UnicodeError):
        pass


def _dial(host: str, port: int, timeout) -> socket.socket:
    last: OSError | None = None
    for family, kind, proto, _, addr in resolve(host, port):
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(timeout)
            sock.connect(addr)
            return sock
        except OSError as exc:
            sock.close()
            last = exc
    raise last or OSError("alamat tidak ditemukan")


class _HTTP(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = _dial(self.host, self.port, self.timeout)


class _HTTPS(http.client.HTTPSConnection):
    def connect(self) -> None:
        sock = _dial(self.host, self.port, self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTP, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_HTTPS, req)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # the 3xx answer is reported as an HTTP error


# No proxy from the environment: it would connect for us, unchecked.
_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _HTTPHandler, _HTTPSHandler, _NoRedirect)


def urlopen(req: urllib.request.Request, timeout: float):
    return _opener.open(req, timeout=timeout)


def send_udp(data: bytes, host: str, port: int, timeout: float = 3) -> None:
    family, kind, proto, _, addr = resolve(host, port, socket.SOCK_DGRAM)[0]
    with socket.socket(family, kind, proto) as sock:
        sock.settimeout(timeout)
        sock.sendto(data, addr)
