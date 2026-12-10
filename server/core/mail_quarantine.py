"""Find and move one email safely (IMAP), shared matching rules for all providers.

Rules, because the wrong match moves somebody else's mail:
- a Message-ID from the alert is the only key when there is one; no fallback
  to the subject
- a subject must match exactly, and match exactly one message
- every match is re-checked here against the headers of the message itself
- the original is only removed once the server confirmed the copy
- login and search are repeated after a network error, the move itself never is:
  a lost answer does not tell whether the mail was moved
"""
from __future__ import annotations

import imaplib
import re
import ssl
import threading
import time
from email import message_from_bytes
from email.header import decode_header, make_header

MAX_MATCHES = 20       # copies of one Message-ID in a mailbox
MAX_CANDIDATES = 200   # subject hits worth reading
_MSGID = re.compile(r'<[!#-;=?-\[\]-~]{1,900}>')  # printable ASCII, no space " < > \
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
RETRY_DELAYS = (1.0, 4.0)  # seconds before the 2nd and 3rd attempt
_LOCKS: dict[tuple, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


class Skip(Exception):
    """Nothing was touched; the text explains why."""


def retry(fn, again):
    """fn(), repeated after a pause while again(error) says that is safe."""
    for delay in RETRY_DELAYS:
        try:
            return fn()
        except Exception as exc:
            if not again(exc):
                raise
            wait = str((getattr(exc, "headers", None) or {}).get("Retry-After") or "")
        time.sleep(max(delay, min(10, int(wait) if wait.isdecimal() else 0)))
    return fn()


def _transient(exc: Exception) -> bool:
    """Network trouble. Not a refused login (repeating it locks the account)
    and not a bad certificate."""
    return isinstance(exc, (OSError, imaplib.IMAP4.abort)) and not isinstance(
        exc, ssl.SSLError)


def clean_message_id(raw: str) -> str:
    """'<id>' or '' when the alert has none. Raises Skip when it is malformed."""
    raw = str(raw or "").strip()
    if not raw:
        return ""
    if not raw.startswith("<"):
        raw = "<%s>" % raw
    if not _MSGID.fullmatch(raw):
        raise Skip("message_id tidak valid")
    return raw


def clean_subject(raw: str) -> str:
    """Decoded, one line, single spaces: the form used for comparing."""
    raw = str(raw or "")
    try:
        raw = str(make_header(decode_header(raw)))
    except (ValueError, LookupError):  # unknown charset or broken encoding
        pass
    return " ".join(_CONTROL.sub(" ", raw).split())


def pick(candidates: list[tuple], msgid: str, subject: str) -> list:
    """Keys of the messages that really match. candidates = [(key, message-id,
    subject)]."""
    if msgid:
        return [k for k, mid, _ in candidates if str(mid or "").strip() == msgid][:MAX_MATCHES]
    hits = [k for k, _, subj in candidates if clean_subject(subj) == subject]
    if len(hits) > 1:
        raise Skip("subjek cocok dengan %d email (ambigu), butuh message_id" % len(hits))
    return hits


def tls_context(cfg: dict) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ca = str(cfg.get("ca_pem") or "").strip()
    if ca:
        try:
            ctx.load_verify_locations(cadata=ca)
        except (ssl.SSLError, ValueError) as exc:
            raise ValueError("ca_pem bukan sertifikat PEM yang valid") from exc
    return ctx


def _quote(mailbox: str) -> str:
    name = str(mailbox or "").strip()
    if not name or not name.isascii() or _CONTROL.search(name):
        raise ValueError("nama folder IMAP tidak valid: %r" % name[:60])
    return '"%s"' % name.replace("\\", "\\\\").replace('"', '\\"')


def _ok(resp, what: str):
    typ, data = resp
    if typ != "OK":
        last = data[-1] if data else b""
        text = last.decode("utf-8", "replace") if isinstance(last, bytes) else str(last or "")
        raise ValueError("IMAP %s ditolak server: %s" % (what, text[:160]))
    return data


def open_imap(cfg: dict):
    host = str(cfg.get("host") or "").strip()
    port = int(cfg.get("port") or 993)
    if not host:
        raise ValueError("config.host imap kosong")
    if bool(cfg.get("ssl", True)):
        cli = imaplib.IMAP4_SSL(host, port, ssl_context=tls_context(cfg), timeout=10)
    else:
        cli = imaplib.IMAP4(host, port, timeout=10)
    try:
        if not cfg.get("ssl", True):
            if "STARTTLS" in cli.capabilities:
                cli.starttls(ssl_context=tls_context(cfg))
            elif not cfg.get("allow_plaintext"):
                raise ValueError("server IMAP tidak mendukung TLS; password tidak dikirim")
        cli.login(str(cfg.get("user") or ""), str(cfg.get("password") or ""))
    except Exception:
        close(cli)
        raise
    return cli


def close(cli) -> None:
    try:
        cli.logout()
    except Exception:
        pass


def select(cli, mailbox: str, readonly: bool = False) -> None:
    _ok(cli.select(_quote(mailbox), readonly), "select %s" % mailbox)


def _capabilities(cli) -> set[str]:
    """Asked again after login: many servers only announce MOVE by then."""
    data = _ok(cli.capability(), "capability")
    return set(b" ".join(d for d in data if d).decode("ascii", "replace").upper().split())


def _uids(data) -> list[bytes]:
    return data[0].split() if data and data[0] else []


def find(cli, msgid: str, subject: str) -> list[bytes]:
    if msgid:
        uids = _uids(_ok(cli.uid("SEARCH", "HEADER", "Message-ID", '"%s"' % msgid),
                         "search"))
    else:
        # sent as a literal: no quoting to escape, and non-ASCII works
        cli.literal = subject.encode("utf-8")
        uids = _uids(_ok(cli.uid("SEARCH", "CHARSET", "UTF-8", "SUBJECT"), "search"))
    if not uids:
        return []
    if len(uids) > MAX_CANDIDATES:
        raise Skip("terlalu banyak email yang mirip (%d), butuh message_id" % len(uids))
    data = _ok(cli.uid("FETCH", b",".join(uids).decode(),
                       "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID SUBJECT)])"), "fetch")
    candidates = []
    for i, part in enumerate(data):
        if not isinstance(part, tuple):
            continue
        # the UID may come before the literal or after it
        tail = data[i + 1] if i + 1 < len(data) and isinstance(data[i + 1], bytes) else b""
        m = re.search(rb"\bUID (\d+)", part[0]) or re.search(rb"\bUID (\d+)", tail)
        if not m:
            continue
        head = message_from_bytes(part[1])
        candidates.append((m.group(1), " ".join(str(head["Message-ID"] or "").split()),
                           str(head["Subject"] or "")))
    return pick(candidates, msgid, subject)


def _move(cli, uids: list[bytes], target: str) -> str:
    """Move and return a note for the log. Raises before anything is deleted
    when the copy did not succeed."""
    ids = b",".join(uids).decode()
    caps = _capabilities(cli)
    if "MOVE" in caps:
        _ok(cli.uid("MOVE", ids, _quote(target)), "move")
        return ""
    _ok(cli.uid("COPY", ids, _quote(target)), "copy")
    _ok(cli.uid("STORE", ids, "+FLAGS.SILENT", "(\\Deleted)"), "store")
    if "UIDPLUS" in caps:
        _ok(cli.uid("EXPUNGE", ids), "expunge")
        return ""
    # a plain EXPUNGE removes every message flagged \Deleted, also the user's own
    if set(_uids(_ok(cli.uid("SEARCH", "DELETED"), "search"))) == set(uids):
        _ok(cli.expunge(), "expunge")
        return ""
    return " (salinan lama ditandai hapus)"


def _lock(cfg: dict) -> threading.Lock:
    key = (str(cfg.get("host") or "").lower(), str(cfg.get("user") or "").lower())
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def _locate(cfg: dict, source: str, target: str, msgid: str, subject: str,
            create: bool) -> tuple:
    """(open connection, uids). Changes no mail, so it may be repeated."""
    cli = open_imap(cfg)
    try:
        if create:
            cli.create(_quote(target))  # NO = already there; the copy checks it
        select(cli, source)
        uids = find(cli, msgid, subject)
        if not uids:
            raise Skip("email tidak ditemukan di %s" % source)
        return cli, uids
    except Exception:
        close(cli)
        raise


def move_email(cfg: dict, source: str, target: str, msgid: str, subject: str,
               create: bool = False) -> tuple[int, str]:
    """(number of messages moved, note). Raises Skip when nothing matches."""
    _quote(source), _quote(target)
    if source.strip().lower() == target.strip().lower():
        raise ValueError("folder asal dan tujuan sama")
    with _lock(cfg):
        cli, uids = retry(
            lambda: _locate(cfg, source, target, msgid, subject, create), _transient)
        try:
            return len(uids), _move(cli, uids, target)
        finally:
            close(cli)
