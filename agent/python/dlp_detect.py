#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 CAKRA-39: GATED DETECTION PIPELINE (agent 2.6.0+, pipeline_version "2")
==============================================================================

Every file or text goes through the same ordered stages:

  1. scope       path exclusions (policy, each with a reason), legacy
                 allowed_paths, source-code skip by extension, extension in scope
  2. extraction  dlp_document (bounded, no macros) with the legacy reader as
                 fallback; done by the caller, results map to EXTRACT_* codes
  3. validation  NIK structure (province, district, date of birth), Luhn + IIN
                 for cards, NPWP, bank account, phone, e-mail, AWS key, JWT...
  4. context     a label for the data near the value ("NIK:", "No. KTP",
                 "Nomor Kartu Kredit", column header in a table...), data-driven
  5. scoring     per rule base score; pass at confidence_min, strong at
                 confidence_strong; sample/dummy values never pass
  6. dedup       content sha256 + activity + destination + time bucket
  7. shipper     only events that passed all four checks:
                 data class known, valid per rule, context present, not sample

Every pass and every drop gets a reason code (CONTRACT.md). Drops are never sent
one by one: they are counted (DecisionRecorder) and written, masked, to a
rotating local JSONL log in the agent state dir.

Nothing here reads files or talks to the network; dlp_agent.py does that.
==============================================================================
"""

from __future__ import annotations

import bisect
import base64
import hashlib
import json
import os
import re
import threading
import time
import unicodedata
from datetime import date

import evidence_mask

PIPELINE_VERSION = "2"

# ---------------------------------------------------------------------------
# Reason codes (CONTRACT.md). Order of DROP_PRIORITY = which reason is reported
# first when several apply to one document (the one that got furthest).
# ---------------------------------------------------------------------------
PASS_STRONG = "PASS_STRONG"
PASS_SCORE = "PASS_SCORE"
PATH_EXCLUDED = "PATH_EXCLUDED"
SOURCE_CODE_SKIP = "SOURCE_CODE_SKIP"
EXT_NOT_IN_SCOPE = "EXT_NOT_IN_SCOPE"
FILE_TOO_LARGE = "FILE_TOO_LARGE"
FILE_TIMEOUT = "FILE_TIMEOUT"
EXTRACT_FAILED = "EXTRACT_FAILED"
EXTRACT_UNSUPPORTED = "EXTRACT_UNSUPPORTED"
NO_MATCH = "NO_MATCH"
INVALID_CHECKSUM = "INVALID_CHECKSUM"
INVALID_FORMAT = "INVALID_FORMAT"
NO_CONTEXT = "NO_CONTEXT"
SAMPLE_DATA = "SAMPLE_DATA"
WEAK_ONLY = "WEAK_ONLY"
SCORE_LT_090 = "SCORE_LT_090"
DUP_HASH = "DUP_HASH"
SCAN_ERROR_FAIL_OPEN = "SCAN_ERROR_FAIL_OPEN"
SCAN_ERROR_FAIL_CLOSED = "SCAN_ERROR_FAIL_CLOSED"   # only with fail_mode "closed"
MATCH_CAP_REACHED = "MATCH_CAP_REACHED"     # CAKRA-40: candidate cap per document hit
INSPECT_DEADLINE = "INSPECT_DEADLINE"       # CAKRA-40: inspect() ran out of time
SCAN_ABANDONED = "SCAN_ABANDONED"           # CAKRA-40: too many stuck workers, file skipped

# CAKRA-40: policy-free limits that keep context analysis O(n) on huge lines.
LONG_LINE = 8192          # lines longer than this are analysed in windows
WINDOW_BLOCK = 4096       # window = the match's block plus one block each side
MAX_PASSED = 2000         # stop after this many passed values (already a hit)
MAX_CANDIDATES = 200000   # numeric candidates judged per document
INSPECT_SECONDS = 20.0    # cooperative deadline of one inspect()

PASS_CODES = (PASS_STRONG, PASS_SCORE)
DROP_CODES = (PATH_EXCLUDED, SOURCE_CODE_SKIP, EXT_NOT_IN_SCOPE, FILE_TOO_LARGE,
              FILE_TIMEOUT, EXTRACT_FAILED, EXTRACT_UNSUPPORTED, NO_MATCH,
              INVALID_CHECKSUM, INVALID_FORMAT, NO_CONTEXT, SAMPLE_DATA, WEAK_ONLY,
              SCORE_LT_090, DUP_HASH, SCAN_ERROR_FAIL_OPEN)
# CAKRA-40 extra codes (not in the CONTRACT.md set of 18): each matches [A-Z0-9_]{1,32}.
EXTRA_CODES = (MATCH_CAP_REACHED, INSPECT_DEADLINE, SCAN_ABANDONED)
DROP_PRIORITY = (SAMPLE_DATA, SCORE_LT_090, NO_CONTEXT, INVALID_CHECKSUM,
                 INVALID_FORMAT, WEAK_ONLY, NO_MATCH)

ACTIVITIES = ("clipboard", "removable", "print", "cloud", "network", "local",
              "upload", "download")

DEFAULTS = {
    "confidence_min": 0.90,
    "confidence_strong": 0.97,
    "dedup_window_seconds": 3600,
    "context_window_chars": 60,
    "ktp_field_window_chars": 400,
    "decision_log_max_mb": 4,
    "source_code_skip": {
        "enabled": True,
        "extensions": [".py", ".js", ".ts", ".java", ".cs", ".go", ".php", ".rb",
                       ".c", ".cpp", ".h", ".sql"],
        "reason": "source code holds test constants, not personal data",
    },
}


def setting(config, key):
    """Policy value from config, falling back to the contract default."""
    value = (config or {}).get(key)
    return DEFAULTS[key] if value is None else value


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------
NIK_PROVINCES = {11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 31, 32, 33, 34, 35, 36,
                 51, 52, 53, 61, 62, 63, 64, 65, 71, 72, 73, 74, 75, 76, 81, 82,
                 91, 92, 93, 94, 95, 96, 97}

# Published test numbers of the card networks (never a real customer).
TEST_CARDS = {
    "4111111111111111", "4012888888881881", "4222222222222", "4242424242424242",
    "4000056655665556", "5555555555554444", "5105105105105100", "5200828282828210",
    "2223003122003222", "378282246310005", "371449635398431", "378734493671000",
    "6011111111111117", "6011000990139424", "30569309025904", "38520000023237",
    "3530111333300000", "3566002020360505", "4000000000000002", "4000000000000077",
    "6200000000000005", "4917610000000000", "5425233430109903", "4263982640269299",
}


def digits_of(value):
    return re.sub(r"\D", "", str(value or ""))


def luhn_ok(number):
    d = digits_of(number)
    if len(d) < 12:
        return False
    total, parity = 0, len(d) % 2
    for i, ch in enumerate(d):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_network(number):
    """Issuer network from the IIN prefix, or "" for an unknown prefix."""
    d = digits_of(number)
    n = len(d)
    if d[:1] == "4" and n in (13, 16, 19):
        return "visa"
    p2, p4 = int(d[:2] or 0), int(d[:4] or 0)
    if 51 <= p2 <= 55 and n == 16 or 2221 <= p4 <= 2720 and n == 16:
        return "mastercard"
    if p2 in (34, 37) and n == 15:
        return "amex"
    if (d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3] or 0) <= 649) \
            and 16 <= n <= 19:
        return "discover"
    if 3528 <= p4 <= 3589 and 16 <= n <= 19:
        return "jcb"
    if (d.startswith("36") or d.startswith("38") or 300 <= int(d[:3] or 0) <= 305) \
            and 14 <= n <= 19:
        return "diners"
    if d.startswith("62") and 16 <= n <= 19:
        return "unionpay"
    return ""


def card_check(number):
    """None when valid, else the reason code."""
    d = digits_of(number)
    if not 13 <= len(d) <= 19 or not card_network(d):
        return INVALID_FORMAT
    if not luhn_ok(d):
        return INVALID_CHECKSUM
    return None


def nik_check(number, today=None):
    """NIK / KK number: 16 digits, known province, district and sub-district not
    00, plausible date (women: day + 40), not in the future, serial not 0000."""
    d = digits_of(number)
    if len(d) != 16:
        return INVALID_FORMAT
    if int(d[0:2]) not in NIK_PROVINCES or d[2:4] == "00" or d[4:6] == "00":
        return INVALID_FORMAT
    day, month, yy = int(d[6:8]), int(d[8:10]), int(d[10:12])
    if day > 40:
        day -= 40
    today = today or date.today()
    year = 2000 + yy if 2000 + yy <= today.year else 1900 + yy
    try:
        born = date(year, month, day)
    except ValueError:
        return INVALID_FORMAT
    if born > today or d[12:16] == "0000":
        return INVALID_FORMAT
    return None


def npwp_check(number):
    """NPWP: 15 digits (old format), or 16 digits (NIK as NPWP since 2024)."""
    d = digits_of(number)
    if len(d) == 16:
        return nik_check(d)
    if len(d) != 15:
        return INVALID_FORMAT
    if re.fullmatch(r"(\d)\1+", d) or d[:2] == "00":
        return INVALID_FORMAT
    return None


def rekening_check(number):
    d = digits_of(number)
    if not 8 <= len(d) <= 16:
        return INVALID_FORMAT
    return None


def phone_check(number):
    """Indonesian phone: 08.. / 628.. / +628.., 10 to 14 digits."""
    d = digits_of(number)
    if d.startswith("62"):
        d = "0" + d[2:]
    if not re.fullmatch(r"08[1-9]\d{7,11}", d):
        return INVALID_FORMAT
    return None


_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*"
                    r"\.[A-Za-z]{2,24}$")


def email_check(value):
    return None if _EMAIL.match(str(value or "")) else INVALID_FORMAT


def aws_key_check(value):
    t = str(value).strip()
    if not re.fullmatch(r"(?:AKIA|ASIA)[0-9A-Z]{16}", t):
        return INVALID_FORMAT
    if t.endswith("EXAMPLE"):  # AKIAIOSFODNN7EXAMPLE is AWS's documentation key
        return SAMPLE_DATA
    return None


_WEAK_PASSWORDS = {"changeme", "password", "admin", "123456", "qwerty", "letmein",
                   "xxx", "test", "secret", "example", "your_password", "yourpassword",
                   "<password>", "password123", "passw0rd", "p@ssw0rd"}


def password_check(value):
    m = re.search(r"(?:password|passwd|pwd|kata\s*sandi)\s*[:=]\s*(\S+)", str(value), re.I)
    if not m:
        return INVALID_FORMAT
    val = m.group(1).strip("'\",;")
    if val.lower() in _WEAK_PASSWORDS or re.fullmatch(r"[x*.<>{}$%_-]+", val, re.I) \
            or val.startswith(("${", "{{", "<", "%")):
        return SAMPLE_DATA
    kinds = sum(bool(re.search(p, val)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^a-zA-Z0-9]"))
    if len(val) < 10 or kinds < 3:
        return INVALID_FORMAT
    return None


def jwt_check(value):
    head = str(value).split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
        hdr = json.loads(raw.decode("utf-8"))
    except Exception:
        return INVALID_FORMAT
    return None if isinstance(hdr, dict) and "alg" in hdr else INVALID_FORMAT


# ---------------------------------------------------------------------------
# Context table (data-driven). Labels are matched on normalised text: lower
# case, every run of non-letters/digits becomes one space. So "NIK:", "N.I.K",
# "No. KTP", "Nomor  KTP" and "nomor induk\nkependudukan" all match.
# The nearest label before the value wins; NEGATIVE labels (invoice, order,
# SKU...) cancel the context of a value they label.
# ---------------------------------------------------------------------------
CONTEXT_LABELS = {
    "nik": ["nik", "n i k", "no ktp", "nomor ktp", "no e ktp", "nomor e ktp", "ktp",
            "e ktp", "nomor induk kependudukan", "no induk kependudukan",
            "induk kependudukan", "nik ktp", "no nik", "nomor nik", "kartu keluarga",
            "no kk", "nomor kk", "nomor kartu keluarga", "no kartu keluarga",
            "national id", "id number ktp",
            # CAKRA-59: glued spellings ("noKTP", "NomorKTP", "eKTP", "noNIK", "NoKK")
            "noktp", "nomorktp", "noektp", "nomorektp", "ektp", "nonik", "nomornik",
            "nikktp", "nokk", "nomorkk"],
    "kartu_kredit": ["kartu kredit", "no kartu kredit", "nomor kartu kredit", "kartu debit",
                     "nomor kartu debit", "no kartu", "nomor kartu", "card number",
                     "card no", "credit card", "debit card", "cc number", "cc no", "no cc",
                     "nomor cc", "pan", "card", "visa", "mastercard", "master card",
                     "amex", "jcb", "cardholder number", "card num", "kartu"],
    "npwp": ["npwp", "nomor pokok wajib pajak", "no pokok wajib pajak", "tax id",
             "taxpayer id", "nomor npwp", "no npwp"],
    "rekening": ["rekening", "no rek", "no rekening", "nomor rekening", "norek", "no rek bank",
                 "account number", "account no", "acct no", "acc no", "bank account",
                 "rekening bank", "rek"],
    "phone": ["telp", "tel", "telepon", "no telp", "no hp", "nomor hp", "hp", "handphone",
              "phone", "mobile", "wa", "whatsapp", "no wa", "ponsel"],
}
NEGATIVE_LABELS = ["invoice", "inv", "no invoice", "nomor invoice", "faktur", "no faktur",
                   "order", "order id", "no order", "pesanan", "no pesanan", "resi",
                   "no resi", "awb", "tracking", "tracking number", "ref", "referensi",
                   "reference", "no ref", "transaksi", "id transaksi", "trx", "txid",
                   "transaction", "transaction id", "sku", "kode produk", "kode barang",
                   "product code", "barcode", "ean", "upc", "serial", "serial number",
                   "no seri", "sn", "uuid", "guid", "hash", "checksum", "timestamp",
                   "epoch", "session", "request id", "trace id", "batch", "lot",
                   "po number", "no po", "voucher", "kode voucher", "kode booking",
                   "booking", "tiket", "no tiket", "ticket", "imei", "msisdn id"]
# KTP fields: a value without a NIK label still has context when several of these
# appear around it (a typed-out KTP).
KTP_FIELDS = ["tempat tgl lahir", "tempat tanggal lahir", "tgl lahir", "tanggal lahir",
              "jenis kelamin", "gol darah", "golongan darah", "agama", "status perkawinan",
              "kewarganegaraan", "rt rw", "kel desa", "kelurahan", "kecamatan",
              "berlaku hingga", "alamat", "pekerjaan"]
KTP_FIELDS_MIN = 3

# Words that mark a line or document as an example. Strict ones count only as
# a heading in capitals, followed by ":" or in brackets ("Budi Contoh" is a
# name, "CONTOH:" is an example). Loose ones count anywhere on the line.
SAMPLE_STRICT = ["contoh", "sample", "sampel", "example", "test", "testing", "tes",
                 "template", "demo", "simulasi"]
SAMPLE_LOOSE = ["dummy", "lorem", "ipsum", "placeholder", "fiktif", "palsu", "fake",
                "mock", "fixture", "testdata", "dummydata"]
SAMPLE_PHRASES = ["contoh data", "data contoh", "sample data", "data sample", "data sampel",
                  "test data", "data test", "data uji", "data dummy", "dummy data",
                  "hanya contoh", "for testing", "untuk testing", "untuk uji",
                  "nomor contoh", "contoh pengisian", "contoh format", "format contoh",
                  "test card", "kartu test", "kartu uji", "test number", "not real",
                  "bukan data asli", "data fiktif"]

DATA_CLASS = {
    "nik": "PII", "npwp": "PII", "rekening": "PII", "phone": "PII", "email": "PII",
    "kartu_kredit": "PCI",
    "aws_key": "CREDENTIAL", "aws_access_key": "CREDENTIAL", "private_key": "CREDENTIAL",
    "password": "CREDENTIAL", "kata_sandi": "CREDENTIAL", "credential": "CREDENTIAL",
    "jwt": "CREDENTIAL",
    "kata_kunci_rahasia": "CONFIDENTIAL",
}

# Base score per rule once valid + context + not sample. "weak" kinds never
# pass alone (WEAK_ONLY); they only tell what else is in the document.
RULE_SCORE = {
    "nik": 0.97, "nik_fields": 0.94, "kartu_kredit": 0.97, "npwp": 0.95,
    "rekening": 0.92, "aws_key": 0.97, "private_key": 0.98, "password": 0.93,
    "jwt": 0.95,
}
WEAK_KINDS = {"phone", "email", "kata_kunci_rahasia"}
NUMERIC_KINDS = ("nik", "kartu_kredit", "npwp", "rekening", "phone")
# Kinds the numeric engine owns; a config regex of the same name is ignored.
OWNED_KINDS = set(NUMERIC_KINDS) | {"aws_key", "aws_access_key", "private_key", "password",
                                    "kata_sandi", "credential", "jwt", "email",
                                    "kata_kunci_rahasia"}

TEXT_PATTERNS = {
    "aws_key": re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "password": re.compile(r"(?:password|passwd|pwd|kata\s*sandi)\s*[:=]\s*\S+", re.I),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "email": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b"),
    "kata_kunci_rahasia": re.compile(r"\b(?:RAHASIA|CONFIDENTIAL|STRICTLY PRIVATE|SANGAT RAHASIA)\b"),
}
TEXT_CHECKS = {"aws_key": aws_key_check, "password": password_check, "jwt": jwt_check,
               "email": email_check}
# Number candidates: NPWP format, grouped card numbers, Indonesian phone
# numbers, or a plain run of 9 to 19 digits. A run glued to more digits by
# "." or "-" (dates, UUIDs, versions) is not a candidate.
NUMBER = re.compile(
    r"(?<![0-9A-Za-z_])(?<![0-9][.\-])(?:"
    r"\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}"
    # CAKRA-59: NIK groupings (one separator throughout, never glued to more
    # digits): 6-6-4 region/birth date/serial, 4.4.4.4 with dots, 2-2-2-6-4.
    # These shapes are judged as NIK only (see NIK_GROUPED).
    r"|(?<!\d[ ])\d{6}(?P<s1>[ .\-])\d{6}(?P=s1)\d{4}(?![ ]\d)"
    r"|\d{4}\.\d{4}\.\d{4}\.\d{4}"
    r"|(?<!\d[ ])\d{2}(?P<s2>[ .\-])\d{2}(?P=s2)\d{2}(?P=s2)\d{6}(?P=s2)\d{4}(?![ ]\d)"
    r"|\d{4}[ -]\d{6}[ -]\d{5}"
    r"|\d{4}(?:[ -]\d{4}){3}(?:[ -]\d{1,3})?"
    r"|\+?62[ -]?8\d{1,3}(?:[ -]?\d{3,4}){2,3}"
    r"|08\d{1,3}(?:[ -]\d{3,5}){2}"
    r"|\+?\d{9,19}"
    r")(?![0-9A-Za-z_])(?![.\-]\d)")
NPWP_FORMAT = re.compile(r"^\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}$")
# CAKRA-59: candidate shapes that only a NIK is written in. A value in one of
# them is never judged as card, NPWP, account or phone number.
NIK_GROUPED = re.compile(r"^(?:\d{6}([ .\-])\d{6}\1\d{4}|\d{4}\.\d{4}\.\d{4}\.\d{4}"
                         r"|\d{2}([ .\-])\d{2}\2\d{2}\2\d{6}\2\d{4})$")


def _fold_table():
    """Fullwidth ASCII forms (U+FF01..FF5E) and the ideographic space to ASCII,
    every other Unicode decimal digit to 0-9. One character to one character,
    so offsets stay the same."""
    table = {cp: cp - 0xFEE0 for cp in range(0xFF01, 0xFF5F)}
    table[0x3000] = 0x20
    for cp in range(0x80, 0x20000):
        ch = chr(cp)
        if cp not in table and unicodedata.category(ch) == "Nd":
            table[cp] = 0x30 + unicodedata.decimal(ch)
    return table


_FOLD = None


def fold_text(text):
    """CAKRA-59: "ＮＩＫ：３２０１..." reads as "NIK:3201...". ASCII text comes back as is."""
    global _FOLD
    if text.isascii():
        return text
    if _FOLD is None:
        _FOLD = _fold_table()
    return text.translate(_FOLD)


def _norm(text):
    return re.sub(r"[^0-9a-z]+", " ", str(text).lower())


def _phrase_regex(phrases):
    alts = sorted({_norm(p).strip() for p in phrases if _norm(p).strip()},
                  key=len, reverse=True)
    return re.compile(r"(?<![0-9a-z])(?:%s)(?![0-9a-z])" % "|".join(re.escape(a) for a in alts))


class ContextMatcher:
    """Finds the label of a value: in the window before it on the same line (or
    the line above when the value stands alone), the column header of a table,
    a label right after it, or KTP fields around it."""

    def __init__(self, window=60, field_window=400, extra_labels=None, extra_negative=None):
        self.window = int(window)
        self.field_window = int(field_window)
        self.kind_of = {}
        labels = {k: list(v) for k, v in CONTEXT_LABELS.items()}
        for kind, more in (extra_labels or {}).items():
            labels.setdefault(kind, []).extend(more)
        for kind, phrases in labels.items():
            for p in phrases:
                self.kind_of.setdefault(_norm(p).strip(), kind)
        for p in list(NEGATIVE_LABELS) + list(extra_negative or []):
            self.kind_of[_norm(p).strip()] = "neg"   # negative wins on a tie
        self.label_re = _phrase_regex(self.kind_of)
        self.field_re = _phrase_regex(KTP_FIELDS)

    def last_label(self, text):
        """Kind of the last label in text ('neg' for a negative label), or None."""
        last = None
        for m in self.label_re.finditer(_norm(text)):
            last = m.group(0)
        return self.kind_of.get(last) if last else None

    def first_label(self, text):
        m = self.label_re.search(_norm(text))
        return self.kind_of.get(m.group(0)) if m else None

    def ktp_fields(self, text):
        return len({m.group(0) for m in self.field_re.finditer(_norm(text))})


class _Doc:
    """Line index + table headers of one text, built once per document."""

    DELIMS = ("\t", ";", "|", ",")

    def __init__(self, text, matcher):
        self.text = text
        self.matcher = matcher
        self.starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self._headers = None
        self._ktp_possible = None
        self._delim = {}      # line_no -> delimiter (whole line, once)
        self._digits = {}     # line_no -> line holds a 6+ digit run
        self._sample = {}     # (line_no, window start) -> line_is_sample
        self._wdelim = {}     # (line_no, window start) -> delimiter of the window
        self._delim_pos = {}  # (line_no, delim) -> sorted delimiter offsets (long lines)

    def line_no(self, pos):
        return bisect.bisect_right(self.starts, pos) - 1

    def line(self, no):
        start = self.starts[no]
        end = self.starts[no + 1] - 1 if no + 1 < len(self.starts) else len(self.text)
        return start, self.text[start:end]

    def line_len(self, no):
        end = self.starts[no + 1] - 1 if no + 1 < len(self.starts) else len(self.text)
        return end - self.starts[no]

    def view(self, no, pos):
        """(window start offset inside the line, window text, key). Normal lines
        come back whole; a line over LONG_LINE only as the 3 blocks around pos."""
        lstart = self.starts[no]
        if self.line_len(no) <= LONG_LINE:
            return 0, self.line(no)[1], (no, 0)
        block = (pos - lstart) // WINDOW_BLOCK
        ws = max(0, (block - 1) * WINDOW_BLOCK)
        we = min(self.line_len(no), (block + 2) * WINDOW_BLOCK)
        return ws, self.text[lstart + ws:lstart + we], (no, ws)

    def delim_cached(self, no, key, wline):
        d = self._wdelim.get(key, 0)
        if d == 0:
            d = self._wdelim[key] = self.delim_of(wline)
        return d

    def sample_at(self, pos):
        """line_is_sample of the line (window) holding pos, cached."""
        no = self.line_no(pos)
        _ws, wline, key = self.view(no, pos)
        v = self._sample.get(key)
        if v is None:
            v = self._sample[key] = line_is_sample(wline)
        return v

    def line_text_at(self, pos):
        """Line (window) text holding pos, for password_check."""
        return self.view(self.line_no(pos), pos)[1]

    def has_digits(self, no):
        v = self._digits.get(no)
        if v is None:
            v = self._digits[no] = bool(re.search(r"\d{6,}", self.line(no)[1]))
        return v

    def col_index(self, no, delim, col_start):
        """Number of delimiters before col_start in line `no` (whole line)."""
        if self.line_len(no) <= LONG_LINE:
            return self.line(no)[1][:col_start].count(delim)
        pos = self._delim_pos.get((no, delim))
        if pos is None:
            line = self.line(no)[1]
            pos = self._delim_pos[(no, delim)] = [
                m.start() for m in re.finditer(re.escape(delim), line)]
        return bisect.bisect_left(pos, col_start)

    @classmethod
    def delim_of(cls, line):
        best, count = None, 0
        for d in cls.DELIMS:
            c = line.count(d)
            if c > count:
                best, count = d, c
        return best

    def headers(self):
        """{line_no: (delim, {col: kind})} for the header active at that line."""
        if self._headers is None:
            self._headers = {}
            active = None
            for no in range(len(self.starts)):
                _start, line = self.line(no)
                if not line.strip():
                    active = None
                    continue
                delim = self.delim_of(line)
                if delim and not self.has_digits(no):
                    cells = line.split(delim)
                    cols = {}
                    for i, cell in enumerate(cells):
                        if len(cell) <= 48:
                            kind = self.matcher.first_label(cell)
                            if kind:
                                cols[i] = kind
                    if cols and len(cells) >= 2:
                        active = (delim, cols)
                        continue
                if active:
                    self._headers[no] = active
        return self._headers

    def context(self, start, end):
        """(kind or 'neg' or None, how) for the value at text[start:end]."""
        no = self.line_no(start)
        lstart = self.starts[no]
        ws, line, key = self.view(no, start)
        col_start = start - lstart - ws          # offset inside `line` (window)
        before = line[max(0, col_start - self.matcher.window):col_start]
        delim = self.delim_cached(no, key, line)
        if delim:   # in a table the label must be in the same cell
            before = before.rsplit(delim, 1)[-1]
        kind = self.matcher.last_label(before)
        if kind:
            return kind, "label"
        if delim and not before.strip(" :.-="):
            # key/value table row: "NIK<tab>3201..." -> label in the cell before
            cells = line[:col_start].split(delim)
            if len(cells) >= 2 and len(cells[-2]) <= 48:
                kind = self.matcher.last_label(cells[-2])
                if kind:
                    return kind, "cell"
        if no > 0 and (not delim or not line[:col_start].strip(" \t:.-=")):
            # label split over lines ("Nomor Induk\nKependudukan: 3201...") or
            # on the line above a value that stands alone. Not when the line
            # above holds its own value (the label belongs to that one).
            _s, above = self.line(no - 1)
            if above.strip() and not self.has_digits(no - 1):
                kind = self.matcher.last_label(above[-self.matcher.window:] + "\n" + before)
                if kind:
                    return kind, "label"
        header = self.headers().get(no)
        if header and delim == header[0]:
            col = self.col_index(no, delim, start - lstart)
            if col in header[1]:
                return header[1][col], "column"
        after = line[col_start + (end - start):][:30]
        if delim:
            after = after.split(delim, 1)[0]
        kind = self.matcher.first_label(after)
        if kind and kind != "neg":
            return kind, "after"
        return None, ""

    def ktp_possible(self):
        """False when the document cannot hold KTP_FIELDS_MIN distinct field
        labels (not every word of enough labels occurs): then no window can."""
        if self._ktp_possible is None:
            words = set(re.findall(r"[0-9a-z]+", self.text.lower()))
            ok = 0
            for phrase in KTP_FIELDS:
                if set(_norm(phrase).split()) <= words:
                    ok += 1
            self._ktp_possible = ok >= KTP_FIELDS_MIN
        return self._ktp_possible

    def ktp_context(self, start, end):
        if not self.ktp_possible():
            return False
        w = self.matcher.field_window
        around = self.text[max(0, start - w):end + w]
        return self.matcher.ktp_fields(around) >= KTP_FIELDS_MIN


# ---------------------------------------------------------------------------
# Sample / dummy data
# ---------------------------------------------------------------------------
_SEQ_UP = "01234567890123456789"
_SEQ_DOWN = "98765432109876543210"
_STRICT_RE = re.compile(r"(?<![A-Za-z])(%s)(?![A-Za-z])" % "|".join(SAMPLE_STRICT), re.I)
_LOOSE_RE = _phrase_regex(SAMPLE_LOOSE + SAMPLE_PHRASES)


def is_sample_value(digits, extra=()):
    d = digits_of(digits)
    if not d:
        return False
    if d in TEST_CARDS or d in extra:
        return True
    if re.fullmatch(r"(\d)\1+", d) or re.search(r"(\d)\1{7,}", d):
        return True
    if len(d) >= 10 and (d in _SEQ_UP * 2 or d in _SEQ_DOWN * 2):
        return True
    if re.fullmatch(r"(\d{2,4})\1{3,}", d):   # 12341234..., 123123123...
        return True
    return False


def line_is_sample(line):
    """True when a line is marked as an example (see SAMPLE_* lists)."""
    if _LOOSE_RE.search(_norm(line)):
        return True
    for m in _STRICT_RE.finditer(line):
        word = m.group(1)
        tail = line[m.end():m.end() + 2]
        head = line[max(0, m.start() - 1):m.start()]
        if word.isupper() and len(word) > 2:
            return True
        if tail[:1] == ":" or head in ("(", "[") or tail[:1] in (")", "]"):
            return True
    return False


def doc_is_sample(text, name=""):
    """File name or the first three non-empty lines mark the document as an
    example, template or test file."""
    tokens = set(re.split(r"[^a-z0-9]+", os.path.basename(str(name or "")).lower()))
    if tokens & {"contoh", "sample", "samples", "sampel", "dummy", "template", "templates",
                 "lorem", "example", "examples", "mock", "fixture", "fixtures", "test",
                 "tests", "testdata", "fake"}:
        return True
    head = [ln for ln in str(text)[:2000].splitlines() if ln.strip()][:3]
    return any(line_is_sample(ln) for ln in head)


# ---------------------------------------------------------------------------
# Scope (stage 1)
# ---------------------------------------------------------------------------
def _expand(path):
    return os.path.expanduser(os.path.expandvars(str(path)))


def _under(path, root):
    p = os.path.normcase(os.path.abspath(path))
    r = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
    return p == r or p.startswith(r + os.sep) or p.startswith(r + "/")


def exclusions(config):
    """[(root, reason)] from policy path_exclusions and legacy allowed_paths."""
    out = []
    for item in (config or {}).get("path_exclusions") or []:
        if isinstance(item, dict) and item.get("path"):
            out.append((_expand(item["path"]), str(item.get("reason") or "")))
        elif isinstance(item, str) and item:
            out.append((_expand(item), ""))
    for p in (config or {}).get("allowed_paths") or []:
        if p:
            out.append((_expand(p), "legacy allowed_paths"))
    return out


def excluded(config, path):
    """(code, reason) when the path is out of scope by folder, else None."""
    if str(path).startswith(("clipboard://", "printjob://")):
        return None
    for root, reason in exclusions(config):
        if _under(path, root):
            return PATH_EXCLUDED, reason
    return None


def scope_check(config, path):
    """Stage 1 for a file. (code, reason) to drop it, None to scan it."""
    hit = excluded(config, path)
    if hit:
        return hit
    if str(path).startswith(("clipboard://", "printjob://")):
        return None
    ext = os.path.splitext(str(path))[1].lower()
    skip = setting(config, "source_code_skip")
    if isinstance(skip, dict) and skip.get("enabled", True):
        if ext in {str(e).lower() for e in skip.get("extensions") or []}:
            return SOURCE_CODE_SKIP, str(skip.get("reason") or "")
    exts = {str(e).lower() for e in (config or {}).get("file_extensions_to_scan") or []}
    if exts and ext not in exts:
        # Legacy indonesian DLP behaviour: file yang di-rename (mis. canary
        # Payroll.csv -> payroll.dat) tetap masuk pipeline; content sniffing
        # di dlp_document menentukan format sebenarnya.
        if bool((config or {}).get("scan_unknown_high_risk", False)):
            return None
        return EXT_NOT_IN_SCOPE, ""
    return None


# ---------------------------------------------------------------------------
# Detector (stages 3 to 5)
# ---------------------------------------------------------------------------
class Detector:
    """inspect(text) -> decision dict. Thread-safe (no shared mutable state)."""

    def __init__(self, config):
        self.config = config or {}
        self.min = float(setting(self.config, "confidence_min"))
        self.strong = float(setting(self.config, "confidence_strong"))
        self.matcher = ContextMatcher(
            window=setting(self.config, "context_window_chars"),
            field_window=setting(self.config, "ktp_field_window_chars"),
            extra_labels=self.config.get("context_labels"),
            extra_negative=self.config.get("context_negative_labels"))
        self.sample_values = {digits_of(v) for v in self.config.get("sample_values") or []
                              if digits_of(v)}
        # Custom regexes from content_patterns (names the engine does not own).
        self.custom = {}
        for name, pattern in (self.config.get("content_patterns") or {}).items():
            if str(name).startswith("_") or name in OWNED_KINDS:
                continue
            try:
                self.custom[name] = re.compile(pattern, re.I)
            except re.error:
                continue
        self.custom_score = float(self.config.get("custom_pattern_score", 0.90))

    # -- one value --------------------------------------------------------
    def _numeric(self, doc, m, sample_doc):
        """Judge one number. Returns (kind, outcome, score, how) or None when it
        is not a candidate of any kind at all."""
        raw = m.group(0)
        d = digits_of(raw)
        ctx, how = doc.context(m.start(), m.end())
        if NIK_GROUPED.match(raw):
            checks = {k: INVALID_FORMAT for k in NUMERIC_KINDS}
            checks["nik"] = nik_check(d)
        else:
            checks = {"nik": nik_check(d) if len(d) == 16 else INVALID_FORMAT,
                      "kartu_kredit": card_check(d),
                      "npwp": npwp_check(d), "rekening": rekening_check(d),
                      "phone": phone_check(d)}
        formatted_npwp = bool(NPWP_FORMAT.match(raw))
        kind, score = None, 0.0
        if ctx == "neg":
            if checks["nik"] is None or checks["kartu_kredit"] is None:
                return ("nik" if checks["nik"] is None else "kartu_kredit"), NO_CONTEXT, 0.0, how
            return None
        if ctx in NUMERIC_KINDS:
            kind = ctx
            outcome = checks[kind]
            if outcome:
                return kind, outcome, 0.0, how
            score = RULE_SCORE.get(kind, 0.0)
        elif formatted_npwp and checks["npwp"] is None:
            kind, score, how = "npwp", RULE_SCORE["npwp"], "format"
        elif checks["nik"] is None and doc.ktp_context(m.start(), m.end()):
            kind, score, how = "nik", RULE_SCORE["nik_fields"], "ktp-fields"
        elif checks["nik"] is None:
            return "nik", NO_CONTEXT, 0.0, ""
        elif checks["kartu_kredit"] is None:
            return "kartu_kredit", NO_CONTEXT, 0.0, ""
        elif re.match(r"^\+62|^62\d", raw) and checks["phone"] is None:
            kind, score, how = "phone", 0.0, "format"
        else:
            return None
        # A number explicitly labelled NPWP with the legacy 15-digit format is
        # a real taxpayer id even when the digits look sequential; the sequence
        # heuristic is for unlabelled account/card numbers.
        sample_hit = is_sample_value(d, self.sample_values)
        if kind == "npwp" and ctx == "npwp" and len(d) == 15:
            sample_hit = False
        if kind in ("nik", "kartu_kredit", "npwp", "rekening") and (
                sample_hit or sample_doc or doc.sample_at(m.start())):
            return kind, SAMPLE_DATA, score, how
        if kind in WEAK_KINDS:
            return kind, WEAK_ONLY, 0.0, how
        return kind, None, score, how

    def _textual(self, doc, kind, m, sample_doc):
        value = m.group(0)
        check = TEXT_CHECKS.get(kind)
        if kind == "password":
            outcome = password_check(doc.line_text_at(m.start()))
        else:
            outcome = check(value) if check else None
        if outcome:
            return outcome, 0.0
        if kind in WEAK_KINDS:
            return WEAK_ONLY, 0.0
        if sample_doc or doc.sample_at(m.start()):
            return SAMPLE_DATA, 0.0
        return None, RULE_SCORE.get(kind, self.custom_score)

    # -- whole text -------------------------------------------------------
    def inspect(self, text, name=""):
        """Decision for one document or clipboard text.

        {passed, score, strength, data_class, validators, match_count,
         reason_codes, primary, checks, evidence, kinds_seen}
        """
        text = fold_text(str(text or ""))
        doc = _Doc(text, self.matcher)
        sample_doc = doc_is_sample(text, name)
        passed = {}          # kind -> [values]
        best = 0.0
        drops = set()
        seen = set()
        limit = float(self.config.get("inspect_deadline_seconds", INSPECT_SECONDS) or 0)
        deadline = time.monotonic() + limit if limit > 0 else None
        n = npassed = 0
        stopped = None
        for m in NUMBER.finditer(text):
            n += 1
            if n > MAX_CANDIDATES:
                stopped = MATCH_CAP_REACHED
                break
            if deadline and not n & 1023 and time.monotonic() > deadline:
                stopped = INSPECT_DEADLINE
                break
            if npassed >= MAX_PASSED:   # already a hit; the rest only costs time
                break
            res = self._numeric(doc, m, sample_doc)
            if not res:
                continue
            kind, outcome, score, _how = res
            seen.add(kind)
            if outcome:
                drops.add(outcome)
                continue
            passed.setdefault(kind, []).append(m.group(0))
            npassed += 1
            best = max(best, score)
        for kind, rx in list(TEXT_PATTERNS.items()) + list(self.custom.items()):
            if stopped:
                break
            for m in rx.finditer(text):
                if len(passed.get(kind, ())) >= MAX_PASSED:
                    break
                seen.add(kind)
                outcome, score = self._textual(doc, kind, m, sample_doc)
                if outcome:
                    drops.add(outcome)
                    continue
                passed.setdefault(kind, []).append(m.group(0))
                best = max(best, score)
        count = sum(len(v) for v in passed.values())
        if passed and count >= 5:
            best = min(0.99, best + 0.01)   # many valid values: a list, not a one-off
        data_class = ""
        for kind in sorted(passed, key=lambda k: -RULE_SCORE.get(k, self.custom_score)):
            data_class = DATA_CLASS.get(kind, "CUSTOM")
            break
        checks = {"data": data_class, "valid": bool(passed), "context": bool(passed),
                  "not_sample": SAMPLE_DATA not in drops or bool(passed)}
        if passed and best >= self.min:
            strength = "strong" if best >= self.strong else "normal"
            code = PASS_STRONG if strength == "strong" else PASS_SCORE
            evidence = evidence_mask.build(
                (k, v) for k, values in passed.items() for v in values[:2])
            return {"passed": True, "score": round(best, 4), "strength": strength,
                    "data_class": data_class, "validators": sorted(passed),
                    "match_count": count, "reason_codes": [code], "primary": code,
                    "checks": {"data": data_class, "valid": True, "context": True,
                               "not_sample": True},
                    "evidence": evidence, "kinds_seen": sorted(seen)}
        if stopped:
            drops.add(stopped)
        if passed:
            drops.add(SCORE_LT_090)
        if not seen:
            drops.add(NO_MATCH)
        elif not drops:
            drops.add(WEAK_ONLY)
        codes = [c for c in DROP_PRIORITY if c in drops] + sorted(drops - set(DROP_PRIORITY))
        return {"passed": False, "score": round(best, 4) if passed else None,
                "strength": "", "data_class": data_class, "validators": [],
                "match_count": 0, "reason_codes": codes, "primary": codes[0],
                "checks": checks, "evidence": "", "kinds_seen": sorted(seen)}


def as_finding(decision, source=""):
    """Decision -> the finding dict CakraShipper.build_event() reads."""
    return {"verdict": bool(decision.get("passed")),
            "validators": list(decision.get("validators") or []),
            "match_count": int(decision.get("match_count") or 0),
            "data_class": decision.get("data_class") or "",
            "confidence": float(decision.get("score") or 0.0),
            "evidence": decision.get("evidence") or "",
            "source": source, "decision": decision}


# ---------------------------------------------------------------------------
# Dedup (stage 6)
# ---------------------------------------------------------------------------
def content_sha256(data):
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data or b"").hexdigest()


def window_bucket(now, window_seconds):
    return int(float(now) // max(1, int(window_seconds)))


def dedup_key(content_hash, activity, destination, bucket):
    raw = "%s|%s|%s|%d" % (content_hash, activity, str(destination or "").lower(), bucket)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def event_id(agent, content_hash, activity, destination, bucket):
    """64 hex, stable for the same agent + content + activity + destination +
    window bucket (CONTRACT.md); the server dedups on it."""
    raw = "%s|%s|%s|%s|%d" % (str(agent or "").lower(), content_hash, activity,
                              str(destination or "").lower(), bucket)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


class Deduper:
    """Seen keys with their time, saved in the state dir."""

    def __init__(self, path, window_seconds=3600):
        self.path = path
        self.window = int(window_seconds)
        self._lock = threading.Lock()
        try:
            with open(path, "r", encoding="utf-8") as f:
                self.seen = {k: float(v) for k, v in json.load(f).items()}
        except Exception:
            self.seen = {}

    def check_and_mark(self, key, now=None):
        """True when the key was already seen in this window (a duplicate)."""
        now = time.time() if now is None else now
        with self._lock:
            ts = self.seen.get(key)
            if ts is not None and now - ts < self.window:
                return True
            self.seen[key] = now
            cutoff = now - self.window
            self.seen = {k: v for k, v in self.seen.items() if v >= cutoff}
            self._save()
            return False

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.seen, f)
            os.replace(tmp, self.path)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Decision log + stats
# ---------------------------------------------------------------------------
class DecisionRecorder:
    """Counts every pass/drop by reason (decision_stats for the shipper) and
    writes a masked line per decision to state/decisions.jsonl (rotated)."""

    MAX_SAMPLES = 20

    def __init__(self, state_dir, max_mb=4, now=time.time):
        self.path = os.path.join(state_dir, "decisions.jsonl") if state_dir else ""
        self.max_bytes = int(float(max_mb) * 1024 * 1024)
        self._now = now
        self._lock = threading.Lock()
        self._reset()

    def _reset(self):
        self.window_start = int(self._now())
        self.counts = {}
        self.samples = []

    def record(self, codes, path="", activity="", score=None, data_class="", evidence=""):
        codes = [c for c in (codes or []) if isinstance(c, str)] or [NO_MATCH]
        primary = codes[0]
        ext = os.path.splitext(str(path))[1].lower()
        if not re.fullmatch(r"\.[a-z0-9]{1,10}", ext or ""):
            ext = ""
        path_hash = hashlib.sha256(str(path).lower().encode("utf-8", "replace")).hexdigest() \
            if path else ""
        with self._lock:
            self.counts[primary] = self.counts.get(primary, 0) + 1
            if primary not in PASS_CODES and len(self.samples) < self.MAX_SAMPLES:
                self.samples.append({"reason_codes": codes[:8], "path_hash": path_hash,
                                     "ext": ext, "score": score})
        line = {"ts": int(self._now()), "codes": codes[:8], "activity": activity,
                "path_hash": path_hash, "ext": ext, "score": score,
                "data_class": data_class, "evidence": evidence_mask.safe(evidence)}
        self._write(line)

    def _write(self, line):
        if not self.path:
            return
        try:
            with self._lock:
                if os.path.exists(self.path) and os.path.getsize(self.path) > self.max_bytes:
                    os.replace(self.path, self.path + ".1")
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(line, ensure_ascii=True) + "\n")
        except Exception:
            pass   # the log is best effort; it never stops a scan

    def take_stats(self):
        """decision_stats for the next ingest (CONTRACT.md) and start a new
        window; None when nothing was recorded."""
        with self._lock:
            if not self.counts:
                return None
            out = {"window_start": self.window_start, "window_end": int(self._now()),
                   "counts": dict(self.counts), "samples": list(self.samples)}
            self._reset()
            return out

    def put_back(self, stats):
        """Merge stats that could not be handed over back into the window."""
        if not stats:
            return
        with self._lock:
            self.window_start = min(self.window_start, int(stats.get("window_start") or
                                                           self.window_start))
            for k, v in (stats.get("counts") or {}).items():
                self.counts[k] = self.counts.get(k, 0) + int(v)
            room = self.MAX_SAMPLES - len(self.samples)
            if room > 0:
                self.samples = list(stats.get("samples") or [])[:room] + self.samples
