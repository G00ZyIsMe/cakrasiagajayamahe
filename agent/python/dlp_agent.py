#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 DLP AGENT SEDERHANA (Educational / Prototype)
==============================================================================
Mencakup 7 fungsi inti DLP yang dibahas sebelumnya:
  1. Penemuan dan klasifikasi data
  2. Inspeksi konten
  3. Kebijakan (policy engine)
  4. Tindakan otomatis (block / encrypt / alert / log)
  5. Kontrol perangkat (endpoint) - versi simulasi
  6. Monitoring dan laporan
  7. Deteksi perilaku mencurigakan (anomaly detection)

CARA PAKAI CEPAT:
  1. Edit dlp_config.json sesuai kebutuhan (path, pola, kebijakan).
  2. Jalankan: python dlp_agent.py --scan        -> pindai & klasifikasi file
  3. Jalankan: python dlp_agent.py --simulate    -> simulasi event (email/usb/dst)
  4. Jalankan: python dlp_agent.py --report      -> cetak laporan ringkas
  5. Jalankan: python dlp_agent.py --all         -> jalankan semuanya berurutan

CATATAN PENTING:
  - Ini PROTOTIPE untuk belajar konsep, bukan produk DLP siap produksi.
  - Fungsi endpoint control (USB/print/clipboard) di sini SIMULASI LOGIKA,
    bukan pemblokiran nyata di OS. Pemblokiran nyata butuh hak admin dan
    API/registry khusus (dijelaskan di komentar masing-masing fungsi).
  - Hanya dijalankan pada sistem yang memang berwenang/berizin Anda kelola.
==============================================================================
"""

import os
import re
import sys
import json
import csv
import time
import sqlite3
from pathlib import Path
import shutil
import hashlib
import platform
import argparse
import base64
import getpass
import tempfile
import traceback
from datetime import datetime, timedelta
from collections import defaultdict
import copy

# Library opsional untuk enkripsi nyata (pip install cryptography)
try:
    from cryptography.fernet import Fernet
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# --- Library opsional untuk FITUR BARU: multi-format content extraction ---
try:
    import docx  # pip install python-docx -> baca isi file .docx
    HAS_DOCX = True
except ImportError:
    HAS_DOCX = False

try:
    import pdfplumber  # pip install pdfplumber -> baca isi file .pdf
    HAS_PDF = True
except ImportError:
    HAS_PDF = False

try:
    import openpyxl as _openpyxl_reader  # sudah dipakai juga di tempat lain, aman re-import
    HAS_XLSX = True
except ImportError:
    HAS_XLSX = False

try:
    from pptx import Presentation  # pip install python-pptx -> baca isi file .pptx
    HAS_PPTX = True
except ImportError:
    HAS_PPTX = False

try:
    import xlrd  # pip install xlrd -> baca isi file .xls lama
    HAS_XLS = True
except ImportError:
    HAS_XLS = False

# --- Library opsional untuk FITUR BARU: realtime monitoring ---
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False

# --- Integrasi server Cakra (opsional; agent tetap jalan standalone tanpa ini) ---
try:
    from cakra_shipper import CakraShipper
    HAS_SHIPPER = True
except ImportError:
    HAS_SHIPPER = False

# --- Skor Siaga (S/J/P/W) + insiden, dipakai untuk event dan remote gating ---
try:
    from cakra_scoring import ScoringEngine, new_incident_id  # noqa: F401
    HAS_SCORING = True
except ImportError:
    HAS_SCORING = False

    def new_incident_id(now=None):
        return "INC-%s-%s" % (datetime.now().strftime("%Y%m%d-%H%M%S"),
                              os.urandom(4).hex())

# --- Tamper-evidence activity DB (hash-chain) ---
try:
    from cakra_integrity import insert_activity, verify_activity_chain
except ImportError:
    def insert_activity(conn, row, hash_chain=True):
        fields = ["timestamp", "user", "file_path", "label", "detected_types",
                  "channel", "action_taken", "detail", "risk_score", "incident",
                  "incident_id", "content_hash", "chain_id"]
        conn.execute(
            "INSERT INTO activity_log (%s) VALUES (%s)" % (
                ",".join(fields), ",".join("?" for _ in fields)),
            tuple(row.get(name) for name in fields))
        conn.commit()

    def verify_activity_chain(conn):
        return False, {"state": "module_missing", "checked": 0, "legacy": 0}

# --- Canary mesh: file jebakan dengan token unik ---
try:
    from cakra_canary import CanaryRegistry, generate_canaries
    HAS_CANARY = True
except ImportError:
    HAS_CANARY = False

# --- Exfil storyline: korelasi activity + visibility ---
try:
    from cakra_chain import ChainDetector
    HAS_CHAIN = True
except ImportError:
    HAS_CHAIN = False

# --- Policy engine 2.5 (signed rules, exception, cumulative) ---
try:
    from policy_engine import PolicyEngine as SignedPolicyEngine
    from policy_engine import verify_policy_set, policy_set_hash
    HAS_POLICY_ENGINE = True
except ImportError:
    HAS_POLICY_ENGINE = False

# --- CAKRA-63: kebijakan USB bertanda tangan dari panel (policy_set) ---
try:
    import usb_policy
    HAS_USB_POLICY = True
except Exception:
    HAS_USB_POLICY = False
try:  # CAKRA-78: blokir USB panel -> event DLP
    import usb_block_events
except Exception:
    usb_block_events = None

# --- CAKRA-79: deteksi malware fase 1 (scan USB, karantina, alert) ---
try:
    from malware.scanner import MalwareGuard
    HAS_MALWARE = True
except Exception:
    HAS_MALWARE = False

# --- CAKRA-66: kode uninstall dari panel (daftar hash offline + laporan) ---
try:
    import uninstall_guard
except Exception:
    uninstall_guard = None

# --- CAKRA-90: update agen otomatis (entri bertanda tangan dari panel) ---
try:
    import cakra_updater
except Exception:
    cakra_updater = None

# --- Native device control 2.5: per-device USB; fs/screen status ---
try:
    from native.usb_devices import enumerate_usb_devices, apply_device_policy
    HAS_NATIVE_USB = True
except Exception:
    HAS_NATIVE_USB = False
try:
    from native.fs_guard import status as _native_fs_status
    from native.screen_guard import status as _native_screen_status
    HAS_NATIVE_GUARD_STATUS = True
except Exception:
    HAS_NATIVE_GUARD_STATUS = False

# --- Manajemen kunci (DPAPI di Windows) untuk enkripsi lokal + antrean ---
try:
    from cakra_crypto import get_fernet as _crypto_get_fernet
    HAS_KEYRING = True
except ImportError:
    HAS_KEYRING = False

# --- Vektor endpoint (clipboard/USB/print/cloud/network/local), opsional ---
try:
    from endpoint_vectors import (ClipboardScanner, RemovableScanner, PrintScanner,
                                  CloudScanner, NetworkScanner, WatchPathScanner,
                                  DocumentProcessScanner, UsbWriteProtect)
    HAS_VECTORS = True
except ImportError:
    HAS_VECTORS = False

# --- Ekstraktor dokumen serius (Word/Excel/PPT/PDF/ODF/RTF/ZIP/EML) ---
try:
    from dlp_document import extract_document as _extract_document
    HAS_DOCUMENT_EXTRACTOR = True
except ImportError:
    HAS_DOCUMENT_EXTRACTOR = False

# --- Library opsional untuk FITUR BARU: enforcement endpoint khusus Windows ---
try:
    import winreg  # hanya ada di Windows
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False

import evidence_mask
import data_flow
import panel_check  # CAKRA-75: explains a failed config pull
import agent_policy
import scan_limits  # CAKRA-39: per-file timeout + CPU throttle
import dlp_detect
import user_notice  # CAKRA-81: popup untuk pengguna saat DLP bertindak
import safe_fs  # CAKRA-85: pindah / enkripsi lewat handle, tanpa mengikuti link
import agent_health  # CAKRA-85: event kesehatan agent (watermark, pemindai)
import chat_guard  # CAKRA-67: WhatsApp Desktop / Zoom
try:  # CAKRA-81: enkripsi file dari kebijakan panel (butuh cryptography)
    import cakra_encrypt
    HAS_POLICY_ENCRYPT = cakra_encrypt.HAS_CRYPTO
except ImportError:
    HAS_POLICY_ENCRYPT = False

# CAKRA-81: nama jenis data untuk popup pengguna (tanpa isi datanya)
_WHAT = {"nik": "NIK", "kartu_kredit": "nomor kartu kredit", "npwp": "NPWP",
         "email": "alamat email", "kata_kunci_rahasia": "dokumen rahasia",
         "aws_key": "kunci akses", "private_key": "kunci privat", "password": "kata sandi",
         "jwt": "token akses", "canary": "dokumen jebakan"}


def _what(validators):
    names = []
    for v in validators or []:
        n = _WHAT.get(str(v).lower(), "")
        if n and n not in names:
            names.append(n)
    return ", ".join(names[:3]) or "data pribadi"

CURRENT_OS = platform.system()  # "Windows", "Linux", atau "Darwin" (macOS)


# ==============================================================================
# 0. KONFIGURASI & DATABASE
# ==============================================================================

def load_config(path="dlp_config.json"):
    """Memuat semua parameter dari file JSON agar mudah dicustom tanpa ubah kode."""
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def init_db(db_path):
    """
    Menyiapkan database SQLite untuk menyimpan log aktivitas (fitur 6: monitoring).
    check_same_thread=False dibutuhkan karena mode realtime (--watch) memanggil
    write_log dari thread watchdog yang berbeda dari thread utama; aman di sini
    karena tiap write dilakukan sekuensial lewat callback event, bukan paralel.

    Skema dimigrasi di tempat: database lama tetap dipakai, kolom skor/insiden
    ditambahkan bila belum ada.
    """
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10)
    cur = conn.cursor()
    # WAL: remote_agent membaca DB yang sama (read-only) sementara service
    # menulis; tanpa WAL pembaca dapat memblokir writer dan sebaliknya.
    try:
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=5000")
    except sqlite3.DatabaseError:
        pass
    cur.execute("""
        CREATE TABLE IF NOT EXISTS activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            user TEXT,
            file_path TEXT,
            label TEXT,
            detected_types TEXT,
            channel TEXT,
            action_taken TEXT,
            detail TEXT
        )
    """)
    # Migrasi kolom skor + insiden (aman dijalankan berulang).
    columns = {row[1] for row in cur.execute("PRAGMA table_info(activity_log)")}
    for name, decl in (
        ("risk_score", "REAL DEFAULT 0"),
        ("incident", "INTEGER DEFAULT 0"),
        ("incident_id", "TEXT"),
        ("content_hash", "TEXT"),
        ("chain_id", "TEXT"),
        ("prev_hash", "TEXT"),
        ("row_hash", "TEXT"),
    ):
        if name not in columns:
            cur.execute("ALTER TABLE activity_log ADD COLUMN %s %s" % (name, decl))
    cur.execute("CREATE INDEX IF NOT EXISTS idx_activity_incident "
                "ON activity_log(incident_id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_activity_user_time "
                "ON activity_log(user, timestamp)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_activity_chain "
                "ON activity_log(chain_id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_activity_ts "
                "ON activity_log(timestamp)")
    conn.commit()
    return conn


def write_log(conn, user, file_path, label, detected_types, channel, action_taken,
              detail="", risk_score=None, incident=None, incident_id="",
              content_hash="", chain_id="", hash_chain=True):
    """Mencatat satu baris aktivitas; 2.4.1 menambah hash-chain tamper-evidence."""
    insert_activity(conn, {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "user": user,
        "file_path": file_path,
        "label": label,
        "detected_types": ",".join(detected_types),
        "channel": channel,
        "action_taken": action_taken,
        "detail": detail,
        "risk_score": float(risk_score or 0),
        "incident": 1 if incident else 0,
        "incident_id": str(incident_id or ""),
        "content_hash": str(content_hash or ""),
        "chain_id": str(chain_id or ""),
    }, hash_chain=hash_chain)


def prune_activity(conn, retention_days):
    """Hapus log lebih tua dari retention_days (0/negatif = nonaktif)."""
    try:
        days = int(retention_days)
    except (TypeError, ValueError):
        days = 0
    if days <= 0:
        return 0
    cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
    try:
        cur = conn.execute("DELETE FROM activity_log WHERE timestamp < ?", (cutoff,))
        conn.commit()
        return int(cur.rowcount or 0)
    except sqlite3.DatabaseError:
        return 0


# ==============================================================================
# 1. PENEMUAN DAN KLASIFIKASI DATA
# ==============================================================================

class DataClassifier:
    """
    Menemukan file di path yang ditentukan, lalu memberi label
    Publik / Internal / Rahasia berdasarkan nama folder + isi konten.
    """

    def __init__(self, config, inspector):
        self.config = config
        self.inspector = inspector  # dipakai untuk override label dari isi konten

    def discover_files(self):
        """Fitur 1a: menemukan semua file yang relevan di scan_paths."""
        exts = tuple(e.lower() for e in self.config["file_extensions_to_scan"])
        found = []
        for base_path in self.config["scan_paths"]:
            if not os.path.exists(base_path):
                continue
            for root, _, files in os.walk(base_path):
                for name in files:
                    if name.lower().endswith(exts):
                        found.append(os.path.join(root, name))
        return found

    def classify_by_folder(self, file_path):
        """Fitur 1b: klasifikasi awal berdasarkan kata kunci nama folder."""
        path_lower = file_path.lower()
        rules = self.config["classification_rules"]["folder_keywords"]
        # Urutan: Rahasia dicek duluan supaya lebih diprioritaskan
        for label in ["Rahasia", "Internal", "Publik"]:
            for keyword in rules.get(label, []):
                if keyword.lower() in path_lower:
                    return label
        return "Internal"  # default aman jika tidak ada kata kunci cocok

    def classify(self, file_path):
        """
        Fitur 1c: klasifikasi akhir = klasifikasi folder, tapi dinaikkan ke
        'Rahasia' otomatis jika isi file ternyata mengandung data sensitif
        (meski lokasinya tidak ditandai rahasia).
        """
        base_label = self.classify_by_folder(file_path)
        detected_types = self.inspector.inspect_file(file_path)

        override_types = set(self.config["classification_rules"]["content_overrides_to_rahasia"])
        if override_types.intersection(detected_types):
            return "Rahasia", detected_types
        return base_label, detected_types


# ==============================================================================
# 2. INSPEKSI KONTEN
# ==============================================================================

class ContentInspector:
    """
    Membaca isi file/pesan dan mengenali jenis data sensitif
    berdasarkan pola regex yang didefinisikan di config.
    """

    def __init__(self, config):
        self.config = config
        # Abaikan key yang diawali "_" (mis. "_catatan") — itu komentar, bukan pola.
        self.patterns = {
            name: re.compile(pattern, re.IGNORECASE)
            for name, pattern in config["content_patterns"].items()
            if not str(name).startswith("_")
        }

    @staticmethod
    def _luhn_valid(number_str):
        """Validasi algoritma Luhn, supaya deteksi kartu kredit tidak asal 16 digit."""
        digits = [int(d) for d in re.sub(r"\D", "", number_str)]
        if len(digits) < 13:
            return False
        checksum = 0
        parity = len(digits) % 2
        for i, d in enumerate(digits):
            if i % 2 == parity:
                d *= 2
                if d > 9:
                    d -= 9
            checksum += d
        return checksum % 10 == 0

    # ------------------------------------------------------------------
    # Validator anti-false-positive (di-port dari agent PowerShell lama).
    # Tujuan: regex boleh longgar, tapi keputusan akhir harus lolos validator.
    # ------------------------------------------------------------------
    _NIK_PROVINSI = {11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 31, 32, 33, 34, 35,
                     36, 51, 52, 53, 61, 62, 63, 64, 65, 71, 72, 73, 74, 75, 76,
                     81, 82, 91, 92, 93, 94}

    @staticmethod
    def _nik_valid(digits):
        """NIK 16 digit valid: kode provinsi dikenal + tanggal lahir masuk akal."""
        d = re.sub(r"\D", "", str(digits))
        if len(d) != 16 or not d.isdigit():
            return False
        try:
            prov = int(d[0:2])
        except ValueError:
            return False
        if prov not in ContentInspector._NIK_PROVINSI:
            return False
        if d in {"3201010101900001"}:
            return False
        day = int(d[6:8])
        month = int(d[8:10])
        yy = int(d[10:12])
        if day > 40:  # perempuan: tanggal + 40
            day -= 40
        if day < 1 or day > 31 or month < 1 or month > 12:
            return False
        year = 2000 + yy if yy < 30 else 1900 + yy
        try:
            datetime(year, month, day)
        except ValueError:
            return False
        return True

    @staticmethod
    def _npwp_valid(value):
        """NPWP lama 15 digit; tolak angka berulang dan prefix 00."""
        d = re.sub(r"\D", "", str(value))
        if len(d) != 15 or not d.isdigit():
            return False
        if d[:2] == "00" or re.fullmatch(r"(\d)\1+", d):
            return False
        return True

    @staticmethod
    def _jwt_valid(token):
        """JWT harus punya header JSON dengan alg dan payload claim nyata."""
        t = str(token).strip()
        parts = t.split(".")
        if len(parts) != 3 or any(not p for p in parts):
            return False
        def _decode(part):
            return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        try:
            header = _decode(parts[0])
            payload = _decode(parts[1])
        except Exception:
            return False
        if not isinstance(header, dict) or not header.get("alg"):
            return False
        if not isinstance(payload, dict):
            return False
        return any(k in payload for k in ("sub", "iss", "aud", "exp", "iat", "nbf", "jti"))

    @staticmethod
    def _private_key_valid(text):
        """Private key harus blok lengkap, bukan sekadar header di dokumentasi."""
        return bool(re.search(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{32,}-----END [A-Z ]*PRIVATE KEY-----",
            str(text), re.IGNORECASE))

    # Nomor kartu test yang umum (harus DITOLAK supaya tidak false positive).
    _TEST_CARDS = {
        "4111111111111111", "4012888888881881", "4222222222222",
        "5555555555554444", "5105105105105100", "378282246310005",
        "371449635398431", "6011111111111117", "30569309025904",
        "3530111333300000", "4000000000000002", "4000000000000000000",
        "0000000000000000",
    }

    @classmethod
    def _kartu_valid(cls, number_str):
        """Kartu kredit valid: lolos Luhn DAN bukan nomor test / angka berulang."""
        digits = re.sub(r"\D", "", str(number_str))
        if not digits:
            return False
        if digits in cls._TEST_CARDS:
            return False
        if re.fullmatch(r"(\d)\1+", digits):  # semua digit sama, mis. 1111...
            return False
        return cls._luhn_valid(digits)

    @staticmethod
    def _aws_key_valid(token):
        """AWS Access Key: AKIA + 16 char, tapi TOLAK contoh dokumentasi."""
        t = str(token).strip()
        if not re.fullmatch(r"AKIA[0-9A-Z]{16}", t):
            return False
        if t.endswith("EXAMPLE"):  # AKIAIOSFODNN7EXAMPLE adalah contoh resmi AWS
            return False
        return True

    @staticmethod
    def _password_kuat(line):
        """Deteksi kredensial hanya bila nilai password terlihat kuat (bukan placeholder)."""
        m = re.search(r"(?:password|passwd|pwd)\s*[:=]\s*(\S+)", str(line), re.IGNORECASE)
        if not m:
            return False
        val = m.group(1)
        lemah = {"changeme", "password", "admin", "123456", "qwerty", "letmein", "xxx", "test"}
        if val.lower() in lemah or len(val) < 8:
            return False
        # kuat bila panjang >= 10 dan mengandung campuran kelas karakter
        kelas = sum([bool(re.search(r"[a-z]", val)), bool(re.search(r"[A-Z]", val)),
                     bool(re.search(r"\d", val)), bool(re.search(r"[^a-zA-Z0-9]", val))])
        return len(val) >= 10 and kelas >= 3

    def document_status(self, file_path):
        """Status ekstraksi terakhir (ok/too_large/error/missing_library/no_text).

        Dipakai untuk mencatat file dokumen yang tidak bisa diperiksa, alih-alih
        melewatkannya diam-diam (celah evasion lewat file terenkripsi/rusak).
        """
        if not HAS_DOCUMENT_EXTRACTOR:
            return ""
        try:
            max_bytes = int(float(self.config.get("max_file_mb", 8)) * 1024 * 1024)
            extracted = _extract_document(
                file_path,
                max_bytes=max_bytes,
                ocr=bool(self.config.get("ocr_enabled", False)),
                ocr_lang=str(self.config.get("ocr_lang", "eng")),
                max_pages=int(self.config.get("max_document_pages", 200)),
                max_sheets=int(self.config.get("max_document_sheets", 100)),
                max_cells=int(self.config.get("max_document_cells", 250000)),
                max_slides=int(self.config.get("max_document_slides", 200)),
            )
            return str(getattr(extracted, "status", "") or "")
        except Exception:
            return "error"

    def inspect_text(self, text):
        """
        Fitur 2a: inspeksi string/pesan langsung.
        Mengembalikan dict {jenis: jumlah} yang sudah lolos validator —
        bukan sekadar regex cocok, supaya false positive tertekan.
        """
        return {name: len(valid) for name, valid in self._valid_matches(text).items()}

    def _valid_matches(self, text):
        """{jenis: [teks cocok yang lolos validator]}. Teks ini tidak boleh
        disimpan atau dikirim; pakai evidence_mask.build() (CAKRA-37)."""
        found = {}
        for name, regex in self.patterns.items():
            matches = [m if isinstance(m, str) else "".join(m) for m in regex.findall(text)]
            if not matches:
                continue
            if name == "kartu_kredit":
                valid = [m for m in matches if self._kartu_valid(m)]
            elif name == "nik":
                valid = [m for m in matches if self._nik_valid(m)]
            elif name == "npwp":
                valid = [m for m in matches if self._npwp_valid(m)]
            elif name == "jwt":
                valid = [m for m in matches if self._jwt_valid(m)]
            elif name == "private_key":
                valid = matches[:1] if self._private_key_valid(text) else []
            elif name in ("aws_key", "aws_access_key"):
                valid = [m for m in matches if self._aws_key_valid(m)]
            elif name in ("password", "kata_sandi", "credential"):
                valid = matches if self._password_kuat(text) else []
            else:
                valid = matches
            if valid:
                found[name] = valid
        return found

    def inspect(self, text):
        """Kompatibilitas: kembalikan daftar jenis yang lolos validator."""
        return list(self.inspect_text(text).keys())

    def inspect_file(self, file_path):
        """Fitur 2b: inspeksi isi file di disk. Mengembalikan daftar jenis lolos validator."""
        text = self.extract_text(file_path)
        if text is None:
            return []
        return list(self.inspect_rich(text, source=file_path).get("validators", []))

    # Pemetaan jenis data -> kelas data DLP (dipakai event ke server).
    _DATA_CLASS = {
        "nik": "PII",
        "kartu_kredit": "PCI",
        "aws_key": "CREDENTIAL", "aws_access_key": "CREDENTIAL",
        "private_key": "CREDENTIAL",
        "password": "CREDENTIAL", "kata_sandi": "CREDENTIAL", "credential": "CREDENTIAL",
        "kata_kunci_rahasia": "CONFIDENTIAL",
        "email": "PII",
        "npwp": "PII",
        "jwt": "CREDENTIAL",
    }

    # Validator yang cukup kuat untuk memicu event. Validator lemah hanya
    # memperkaya evidence, tidak boleh membuat verdict True sendirian.
    STRONG = {"nik", "kartu_kredit", "aws_key", "aws_access_key", "private_key",
              "password", "kata_sandi", "credential", "npwp", "jwt"}
    WEAK = {"email", "kata_kunci_rahasia", "classification_banner", "credit_card"}

    def inspect_rich(self, text, source=""):
        """
        Versi kaya inspect_text untuk event ke server Cakra.
        Mengembalikan dict mirip Finding di agent PowerShell lama:
        {verdict, validators, match_count, data_class, confidence, evidence}

        False-positive control:
        - Hanya validator STRONG yang boleh memberi verdict.
        - NIK tunggal tanpa konteks identitas tidak memicu event.
        - Kartu kredit yang bertabrakan dengan NIK tanpa konteks kartu dibuang.
        """
        matched = self._valid_matches(text)
        raw_found = {name: len(v) for name, v in matched.items()}
        found = {k: v for k, v in raw_found.items() if k in self.STRONG}
        # NIK: satu nomor tanpa label konteks terlalu mudah jadi false positive.
        if found.get("nik") == 1 and bool(self.config.get("nik_require_context", True)):
            if not re.search(r"(nik|ktp|nomor\s+induk|identitas|kependudukan|penduduk|nasabah|karyawan|pegawai|siswa|pasien|rekam\s+medis|customer|pelanggan|npwp)", str(text), re.IGNORECASE):
                found.pop("nik", None)
        # NPWP juga mudah tertukar dengan nomor invoice/akun. Wajib konteks pajak.
        if found.get("npwp") and bool(self.config.get("npwp_require_context", True)):
            if not re.search(r"(npwp|pajak|tax|wajib\s+pajak|nomor\s+pajak|faktur\s+pajak|pph|ppn)", str(text), re.IGNORECASE):
                found.pop("npwp", None)
        # Kartu tunggal tanpa konteks finansial bukan bukti cukup. Dua nomor
        # kartu berbeda dalam satu file baru dianggap sinyal kuat.
        if found.get("kartu_kredit") and bool(self.config.get("card_require_context", True)):
            card_ctx = r"(kartu|card|visa|mastercard|credit|debit|\bcc\b|masa\s+berlaku|expired|\bexp\b|checkout|payment|pembayaran|invoice|transaksi|tagihan|billing)"
            if not re.search(card_ctx, str(text) + " " + str(source), re.IGNORECASE) and found["kartu_kredit"] < 2:
                found.pop("kartu_kredit", None)
        # NIK 16 digit kadang lolos Luhn. Bila NIK dan kartu sama-sama terdeteksi
        # tetapi tidak ada konteks kartu, buang kartu.
        # Gunakan raw_found: NIK bisa sudah dibuang oleh aturan context di atas,
        # tetapi tetap harus mencegah nomor NIK 16 digit dianggap kartu kredit.
        if "kartu_kredit" in found and "nik" in raw_found:
            if not re.search(r"(kartu|card|visa|mastercard|credit|debit|\bcc\b|masa\s+berlaku|expired|\bexp\b)", str(text) + " " + str(source), re.IGNORECASE):
                found.pop("kartu_kredit", None)
        validators = list(found.keys())
        match_count = sum(found.values())
        verdict = bool(validators)
        # data class = prioritas tertinggi yang terdeteksi
        data_class = ""
        for kind in validators:
            dc = self._DATA_CLASS.get(kind)
            if dc in ("SECRET", "CREDENTIAL", "PCI"):
                data_class = dc
                break
            if not data_class:
                data_class = dc or "PII"
        # confidence: validator kuat menaikkan skor
        strong = {"nik", "kartu_kredit", "aws_key", "aws_access_key", "private_key",
                  "npwp", "jwt", "password", "kata_sandi", "credential"}
        if any(v in strong for v in validators):
            confidence = 0.97 if match_count >= 1 else 0.9
        elif validators:
            # Server endpoint menolak confidence < 0.85; validator lemah tetap
            # harus lolos agar email/NPWP/JWT/rahasia tidak hilang di gate.
            confidence = 0.87
        else:
            confidence = 0.0
        evidence = ""
        if verdict:  # CAKRA-37: masked, never the text itself
            evidence = evidence_mask.build(
                (name, value) for name in validators for value in matched.get(name, [])[:2])
        return {
            "verdict": verdict,
            "validators": validators,
            "match_count": match_count,
            "data_class": data_class,
            "confidence": confidence,
            "evidence": evidence,
            "source": source,
        }

    # ------------------------------------------------------------------
    # FITUR BARU (melengkapi limitation #4): dukungan multi-format.
    # Sebelumnya hanya file teks biasa yang bisa dibaca isinya; sekarang
    # ditambahkan pembaca untuk .docx, .pdf, dan .xlsx.
    # ------------------------------------------------------------------
    @staticmethod
    def _mask_evidence(text):
        """Sensor nilai sensitif di evidence agar event tidak menyimpan data mentah."""
        out = str(text)
        out = re.sub(r"\b(\d{4})\d{8}(\d{4})\b", r"\1********\2", out)
        out = re.sub(r"\b(?:\d[ -]?){13,19}\b", "****", out)
        out = re.sub(r"AKIA[0-9A-Z]{16}", "AKIA****************", out)
        out = re.sub(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "jwt:****", out)
        out = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
                     "private-key:****", out, flags=re.S)
        out = re.sub(r"(?i)((?:password|passwd|pwd|secret|token)\s*[:=]\s*)\S+", r"\1****", out)
        return out

    def extract_text(self, file_path):
        """
        Mengekstrak teks dari berbagai format file agar bisa diinspeksi.
        Mengembalikan None jika formatnya tidak didukung atau gagal dibaca,
        supaya pemanggil bisa membedakan "kosong" vs "tidak terbaca".

        Extractor baru (dlp_document) menangani DOCX/XLSX/XLS/PPTX/PDF/ODF/RTF/
        ZIP/EML termasuk header/footer, komentar, text box, sheet tersembunyi,
        dan OCR PDF opsional. Fallback lama tetap dipakai bila modul tidak ada.
        """
        if HAS_DOCUMENT_EXTRACTOR:
            try:
                max_bytes = int(float(self.config.get("max_file_mb", 8)) * 1024 * 1024)
                extracted = _extract_document(
                    file_path,
                    max_bytes=max_bytes,
                    ocr=bool(self.config.get("ocr_enabled", False)),
                    ocr_lang=str(self.config.get("ocr_lang", "eng")),
                    max_pages=int(self.config.get("max_document_pages", 200)),
                    max_sheets=int(self.config.get("max_document_sheets", 100)),
                    max_cells=int(self.config.get("max_document_cells", 250000)),
                    max_slides=int(self.config.get("max_document_slides", 200)),
                )
                if extracted is not None and extracted.text:
                    return extracted.text
            except Exception:
                pass
        ext = os.path.splitext(file_path)[1].lower()
        try:
            if ext in (".txt", ".csv", ".log", ".json", ".md"):
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()

            elif ext == ".docx":
                if not HAS_DOCX:
                    return None  # library belum terpasang: pip install python-docx
                doc = docx.Document(file_path)
                parts = [p.text for p in doc.paragraphs]
                # ikut baca isi tabel, karena data sensitif sering ditaruh di tabel
                for table in doc.tables:
                    for row in table.rows:
                        parts.extend(cell.text for cell in row.cells)
                return "\n".join(parts)

            elif ext == ".pdf":
                if not HAS_PDF:
                    return None  # library belum terpasang: pip install pdfplumber
                texts = []
                with pdfplumber.open(file_path) as pdf:
                    for page in pdf.pages:
                        page_text = page.extract_text() or ""
                        texts.append(page_text)
                return "\n".join(texts)

            elif ext == ".xlsx":
                if not HAS_XLSX:
                    return None  # library belum terpasang: pip install openpyxl
                wb = _openpyxl_reader.load_workbook(file_path, data_only=True, read_only=True)
                parts = []
                for sheet in wb.worksheets:
                    for row in sheet.iter_rows(values_only=True):
                        parts.extend(str(cell) for cell in row if cell is not None)
                return "\n".join(parts)

            elif ext == ".xls":
                if not HAS_XLS:
                    return None  # library belum terpasang: pip install xlrd
                wb = xlrd.open_workbook(file_path, on_demand=True)
                parts = []
                try:
                    for sheet in wb.sheets():
                        for row in sheet.get_rows():
                            for cell in row:
                                if cell.value not in (None, ""):
                                    parts.append(str(cell.value))
                finally:
                    wb.release_resources()
                return "\n".join(parts)

            elif ext == ".pptx":
                if not HAS_PPTX:
                    return None  # library belum terpasang: pip install python-pptx
                prs = Presentation(file_path)
                parts = []
                for slide in prs.slides:
                    for shape in slide.shapes:
                        if getattr(shape, "has_table", False):
                            for row in shape.table.rows:
                                for cell in row.cells:
                                    if cell.text:
                                        parts.append(cell.text)
                        elif getattr(shape, "has_text_frame", False) and shape.text:
                            parts.append(shape.text)
                    notes = getattr(slide, "notes_slide", None)
                    note_frame = getattr(notes, "notes_text_frame", None) if notes else None
                    if note_frame is not None and note_frame.text:
                        parts.append(note_frame.text)
                return "\n".join(parts)

            else:
                return None  # ekstensi tidak dikenali / sengaja tidak didukung
        except Exception:
            return None


# ==============================================================================
# 3. KEBIJAKAN (POLICY ENGINE)
# ==============================================================================

class PolicyEngine:
    """
    Menentukan tindakan apa yang harus diambil, berdasarkan label data
    dan 'channel' (saluran) tempat data itu akan bergerak.
    Contoh channel: email_eksternal, upload_web, usb, print, clipboard, simpan_lokal.
    """

    def __init__(self, config):
        self.policies = config["policies"]

    def evaluate(self, label, channel):
        """
        Mengembalikan (action, rule_name).
        Jika tidak ada aturan yang cocok, default action = 'log' (aman, tidak mengganggu).
        """
        for rule in self.policies:
            if rule["label"] == label and channel in rule["channels"]:
                return rule["action"], rule["rule_name"]
        return "log", "Tidak ada aturan spesifik (default: catat saja)"


# ==============================================================================
# 4. TINDAKAN OTOMATIS
# ==============================================================================

class ActionHandler:
    """
    Mengeksekusi tindakan yang diputuskan PolicyEngine:
    block, encrypt, alert, atau log.
    """

    def __init__(self, config, conn):
        self.config = config["actions_config"]
        self.conn = conn
        os.makedirs(self.config["quarantine_dir"], exist_ok=True)
        os.makedirs(self.config["encrypted_dir"], exist_ok=True)
        self._fernet = self._load_or_create_key() if HAS_CRYPTO else None

    def _load_or_create_key(self):
        """
        Kunci enkripsi lokal. Di Windows kunci dibungkus DPAPI (user scope)
        sehingga file kunci yang disalin ke mesin/akun lain tidak berguna;
        di POSIX file kunci dibuat 0600. Fallback XOR hanya bila cryptography
        benar-benar tidak tersedia.
        """
        key_path = os.path.join(self.config["encrypted_dir"], "dlp_secret.key")
        if not HAS_KEYRING:
            return None
        try:
            fernet = _crypto_get_fernet(key_path)
            if fernet is None:
                print("[crypto] cryptography tidak terpasang; enkripsi dilewati.")
            return fernet
        except Exception as e:
            print(f"[crypto] kunci lokal tidak dapat dibuka: {e}")
            return None

    def execute(self, action, user, file_path, label, detected_types, channel, rule_name,
                scoring=None, block_mode=None, keep_source=False, hash_chain=True):
        """Router utama: panggil fungsi sesuai jenis action."""
        if action == "block":
            detail = self._block(file_path, mode_override=block_mode)
        elif action == "encrypt":
            detail = self._encrypt(file_path, keep_source=keep_source)
        elif action == "alert":
            detail = self._alert(user, file_path, label, channel, rule_name)
        else:  # "log"
            detail = "Dicatat tanpa tindakan tambahan."

        scoring = scoring or {}
        write_log(self.conn, user, file_path, label, detected_types, channel, action,
                   f"[{rule_name}] {detail}",
                   risk_score=scoring.get("score"),
                   incident=scoring.get("incident"),
                   incident_id=scoring.get("incident_id") or "",
                   hash_chain=hash_chain)
        return detail

    def _quarantine_destination(self, file_path):
        base = os.path.basename(file_path)
        dest = os.path.join(self.config["quarantine_dir"], base)
        if not os.path.exists(dest):
            return dest
        stem, ext = os.path.splitext(base)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        candidate = os.path.join(self.config["quarantine_dir"],
                                 "%s-%s%s" % (stem, stamp, ext))
        counter = 1
        while os.path.exists(candidate):
            candidate = os.path.join(
                self.config["quarantine_dir"],
                "%s-%s-%d%s" % (stem, stamp, counter, ext))
            counter += 1
        return candidate

    def _block(self, file_path, mode_override=None):
        """
        Fitur 4a: pindahkan file ke folder karantina.

        block_action=move (default) memindahkan file sehingga aktivitas
        benar-benar dihentikan; block_action=copy menyisakan file asli untuk
        skenario uji/demo. Mode simulasi memaksa copy agar file contoh tidak
        hilang dari folder asalnya.
        """
        if not os.path.lexists(file_path):
            return "Blokir dilewati: file sumber tidak ada (aksi hanya dicatat)."
        dest = self._quarantine_destination(file_path)
        mode = str(mode_override or self.config.get("block_action", "move")).lower()
        try:
            # CAKRA-85 (CAKRA-82 N1): lewat handle, tanpa mengikuti link; hanya file
            # yang dibuka yang dihapus (agent root / SYSTEM, folder milik pengguna)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if mode == "copy":
                safe_fs.move_file(file_path, dest, copy_only=True)
                return f"Diblokir & disalin ke karantina: {dest}"
            safe_fs.move_file(file_path, dest)
            return f"Diblokir & dipindahkan ke karantina: {dest}"
        except Exception as e:
            return f"Blokir GAGAL (file tidak dipindahkan: {e})"

    def _encrypt(self, file_path, keep_source=False):
        """
        Enkripsi file dengan Fernet.

        Mode nyata (keep_source=False) memindahkan plaintext ke karantina
        setelah ciphertext berhasil ditulis, sehingga tidak ada salinan
        plaintext yang tertinggal. Mode simulasi (keep_source=True) hanya
        membuat salinan terenkripsi agar file contoh tidak hilang.

        Tidak ada fallback XOR: bila cryptography tidak tersedia, enkripsi
        gagal tertutup (fail closed) daripada menghasilkan "enkripsi" palsu.
        """
        if not os.path.exists(file_path):
            return "Enkripsi dilewati (file sumber tidak ditemukan)."
        if self._fernet is None:
            return "Enkripsi GAGAL: cryptography/DPAPI tidak tersedia (fail closed)."
        dest = os.path.join(self.config["encrypted_dir"],
                            os.path.basename(file_path) + ".enc")
        if os.path.exists(dest):
            stem, _ = os.path.splitext(os.path.basename(file_path))
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            dest = os.path.join(self.config["encrypted_dir"],
                                "%s-%s.enc" % (stem, stamp))
            counter = 1
            while os.path.exists(dest):
                dest = os.path.join(
                    self.config["encrypted_dir"],
                    "%s-%s-%d.enc" % (stem, stamp, counter))
                counter += 1
        try:
            with safe_fs.SafeFile(file_path) as sf:   # CAKRA-85: tanpa mengikuti link
                raw = sf.read_all()
        except OSError as e:
            return f"Enkripsi GAGAL: file tidak dibaca ({e})"
        encrypted = self._fernet.encrypt(raw)
        tmp_dest = dest + ".tmp"
        try:
            with open(tmp_dest, "wb") as f:
                f.write(encrypted)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_dest, dest)
        except Exception:
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
            return "Enkripsi GAGAL saat menulis ciphertext."
        if keep_source:
            return f"Dienkripsi (Fernet/AES) -> {dest} (sumber dipertahankan, mode simulasi)"
        quarantine = self._quarantine_destination(file_path)
        try:
            os.makedirs(os.path.dirname(quarantine), exist_ok=True)
            safe_fs.move_file(file_path, quarantine)
        except Exception as e:
            return (f"Ciphertext ditulis -> {dest}, tetapi plaintext GAGAL "
                    f"dipindahkan ke karantina: {e}")
        return f"Dienkripsi (Fernet/AES) -> {dest}; plaintext dipindah ke {quarantine}"

    def _alert(self, user, file_path, label, channel, rule_name):
        """Fitur 4c: peringatan. Di produksi, ini diarahkan ke email/Slack/SIEM admin."""
        msg = (f"[ALERT DLP] User={user} mencoba memindahkan file berlabel '{label}' "
               f"via channel '{channel}'. File: {file_path}. Aturan: {rule_name}")
        print(msg)
        return msg


# ==============================================================================
# 5. KONTROL PERANGKAT (ENDPOINT) - VERSI SIMULASI
# ==============================================================================

class EndpointControl:
    """
    Mengecek apakah sebuah channel endpoint (USB/print/clipboard/upload) boleh
    dipakai untuk label data tertentu.

    PENTING: Ini mengembalikan KEPUTUSAN (boolean), bukan benar-benar memblokir
    perangkat di OS. Pemblokiran nyata di Windows biasanya lewat:
      - USB      : Group Policy "Removable Storage Access" atau registry
                   HKLM\\SYSTEM\\CurrentControlSet\\Control\\StorageDevicePolicies
      - Print    : Print Management / Group Policy printer restrictions
      - Clipboard: hook API Windows (ctypes + SetClipboardViewer) + hak admin
      - Upload   : proxy/firewall level (bukan di endpoint Python saja)
    Python di sini berperan sebagai 'otak pengambil keputusan', sedangkan
    eksekusi pemblokiran fisik butuh integrasi tambahan di atas.
    """

    def __init__(self, config):
        self.cfg = config["endpoint_control"]

    def is_allowed(self, label, channel):
        """Fitur 5: True jika channel ini DIIZINKAN untuk label data tersebut."""
        channel_block_map = {
            "usb": self.cfg["block_usb_for_labels"],
            "print": self.cfg["block_print_for_labels"],
            "clipboard": self.cfg["block_clipboard_for_labels"],
            "upload_web": self.cfg["block_upload_for_labels"],
        }
        blocked_labels = channel_block_map.get(channel, [])
        return label not in blocked_labels


# ==============================================================================
# FITUR BARU (melengkapi limitation #1 dan #3): ENFORCEMENT NYATA PER-OS
# ==============================================================================

class OSEndpointEnforcer:
    """
    Berbeda dari EndpointControl (yang cuma menjawab boolean "boleh/tidak"),
    kelas ini MENCOBA mengeksekusi pemblokiran sungguhan di OS yang sedang
    berjalan. Dibuat terpisah supaya jelas mana yang "keputusan" (portable)
    dan mana yang "eksekusi fisik" (tergantung OS, butuh hak admin/root).

    Status dukungan saat ini:
      - Windows : blokir USB via registry StorageDevicePolicies (butuh admin)
      - Linux   : blokir USB via udev rule (butuh root + reload udev)
      - Lainnya : tidak didukung, akan melaporkan "unsupported"
    """

    def __init__(self, config):
        self.cfg = config["endpoint_control"]
        self.os_name = CURRENT_OS

    def apply_usb_policy(self, block: bool):
        """
        Titik masuk tunggal yang cross-platform: otomatis pilih implementasi
        sesuai OS yang terdeteksi. Mengembalikan dict berisi status & pesan.
        """
        if self.os_name == "Windows":
            return self._apply_usb_windows(block)
        elif self.os_name == "Linux":
            return self._apply_usb_linux(block)
        elif self.os_name == "Darwin":
            return self._apply_usb_mac(block)
        else:
            return {"status": "unsupported", "detail": f"OS '{self.os_name}' belum didukung untuk enforcement USB nyata."}

    def _apply_usb_windows(self, block: bool):
        """
        Mengatur registry key yang sama dipakai Windows untuk membatasi storage
        removable: HKLM\\SYSTEM\\CurrentControlSet\\Control\\StorageDevicePolicies\\WriteProtect
        WriteProtect=1 -> USB removable storage read-only (tidak bisa ditulis/disalin keluar).
        WriteProtect=0 -> normal.
        WAJIB dijalankan sebagai Administrator, dan HAS_WINREG harus True (hanya ada di Windows asli).
        """
        if not HAS_WINREG:
            return {"status": "error", "detail": "Modul 'winreg' tidak tersedia (bukan berjalan di Windows asli)."}
        try:
            key_path = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
            key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 1 if block else 0)
            winreg.CloseKey(key)
            status = "USB diset READ-ONLY (blokir tulis/salin keluar)" if block else "USB dikembalikan normal"
            return {"status": "success", "detail": status}
        except PermissionError:
            return {"status": "error", "detail": "Izin ditolak. Jalankan skrip sebagai Administrator."}
        except Exception as e:
            return {"status": "error", "detail": f"Gagal mengubah registry: {e}"}

    def _apply_usb_linux(self, block: bool):
        """
        CAKRA-65: sama dengan blokir panel di Linux (usb_policy.LinuxBackend):
        aturan udev membuat USB storage read-only saat dicolok, USB yang sudah
        terpasang dibuat read-only + remount ro. WAJIB root. (Aturan demo lama
        yang menulis 'authorized' tidak dipakai lagi.)
        """
        try:
            from usb_policy import LinuxBackend
            backend = LinuxBackend()
            if not backend.supported():
                return {"status": "error", "detail": "Izin ditolak. Jalankan sebagai root (sudo)."}
            res = backend.global_set(block) or {}
            if res.get("status") == "ok":
                return {"status": "success", "detail": res.get("detail") or ""}
            return {"status": "error", "detail": res.get("detail") or "gagal"}
        except Exception as e:
            return {"status": "error", "detail": f"Gagal menerapkan blokir USB: {e}"}

    def _apply_usb_mac(self, block: bool):
        """
        CAKRA-86: macOS (usb_policy.MacBackend): volume USB yang ter-mount
        di-remount read-only. Dari baris perintah ini sekali jalan: USB yang
        dicolok SESUDAHNYA hanya ikut read-only bila daemon (LaunchDaemon) jalan,
        karena pengawas /Volumes hidup di proses daemon. WAJIB root.
        """
        try:
            from usb_policy import MacBackend
            backend = MacBackend(start_thread=False)
            if not backend.supported():
                return {"status": "error", "detail": "Izin ditolak. Jalankan sebagai root (sudo)."}
            res = backend.global_set(block) or {}
            if res.get("status") == "ok":
                return {"status": "success", "detail": res.get("detail") or ""}
            return {"status": "error", "detail": res.get("detail") or "gagal"}
        except Exception as e:
            return {"status": "error", "detail": f"Gagal menerapkan blokir USB: {e}"}


# ==============================================================================
# 6. MONITORING DAN LAPORAN
# ==============================================================================

class Reporter:
    """Membaca activity_log dan menyusun laporan ringkas untuk audit/dashboard."""

    def __init__(self, conn, report_dir):
        self.conn = conn
        os.makedirs(report_dir, exist_ok=True)
        self.report_dir = report_dir

    def summary_by_user(self):
        """Fitur 6a: ringkasan jumlah aktivitas & pelanggaran per user."""
        cur = self.conn.cursor()
        cur.execute("""
            SELECT user,
                   COUNT(*) as total_event,
                   SUM(CASE WHEN action_taken='block' THEN 1 ELSE 0 END) as diblokir,
                   SUM(CASE WHEN action_taken='alert' THEN 1 ELSE 0 END) as diperingatkan
            FROM activity_log
            GROUP BY user
            ORDER BY total_event DESC
        """)
        return cur.fetchall()

    @staticmethod
    def _csv_safe(value):
        """Cegah formula injection saat CSV dibuka di Excel/LibreOffice."""
        text = "" if value is None else str(value)
        if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + text
        return text

    def export_csv(self, filename="laporan_dlp.csv"):
        """Fitur 6b: ekspor seluruh log mentah ke CSV untuk audit detail."""
        cur = self.conn.cursor()
        cur.execute("SELECT timestamp, user, file_path, label, detected_types, channel, action_taken, detail FROM activity_log")
        rows = cur.fetchall()
        path = os.path.join(self.report_dir, filename)
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            header = ["timestamp", "user", "file_path", "label", "detected_types", "channel", "action_taken", "detail"]
            writer.writerow([self._csv_safe(x) for x in header])
            writer.writerows([self._csv_safe(x) for x in row] for row in rows)
        return path

    def print_summary(self):
        """Mencetak ringkasan ke layar (versi sederhana dari 'dashboard')."""
        print("\n=== RINGKASAN AKTIVITAS DLP PER USER ===")
        print(f"{'User':<18}{'Total Event':<15}{'Diblokir':<12}{'Diperingatkan':<15}")
        for user, total, blocked, alerted in self.summary_by_user():
            print(f"{user:<18}{total:<15}{blocked:<12}{alerted:<15}")


# ==============================================================================
# 7. DETEKSI PERILAKU MENCURIGAKAN (ANOMALY DETECTION)
# ==============================================================================

class AnomalyDetector:
    """
    Mendeteksi pola tidak wajar secara sederhana (threshold-based), misalnya
    satu user melakukan terlalu banyak aktivitas data sensitif dalam waktu singkat
    -> indikasi mass download / insider threat.
    """

    def __init__(self, config, conn):
        self.max_events = config["anomaly_detection"]["max_events_per_user_per_window"]
        self.window = timedelta(minutes=config["anomaly_detection"]["time_window_minutes"])
        self.conn = conn

    def check_recent_activity(self):
        """Fitur 7: cek log beberapa menit terakhir, flag user yang melebihi ambang batas."""
        cutoff = (datetime.now() - self.window).isoformat(timespec="seconds")
        cur = self.conn.cursor()
        cur.execute("""
            SELECT user, COUNT(*) as jumlah
            FROM activity_log
            WHERE timestamp >= ?
            GROUP BY user
        """, (cutoff,))

        flagged = []
        for user, jumlah in cur.fetchall():
            if jumlah > self.max_events:
                flagged.append((user, jumlah))
        return flagged

    def print_alerts(self):
        flagged = self.check_recent_activity()
        if not flagged:
            print("\n=== DETEKSI ANOMALI === Tidak ada aktivitas mencurigakan dalam window waktu terakhir.")
            return
        print("\n=== DETEKSI ANOMALI === PERINGATAN, ditemukan aktivitas tidak wajar:")
        for user, jumlah in flagged:
            print(f"  -> User '{user}' melakukan {jumlah} aktivitas dalam {self.window} terakhir "
                  f"(ambang batas: {self.max_events}). Kemungkinan mass download / insider threat.")


# ==============================================================================
# FITUR BARU (melengkapi limitation #2): REALTIME MONITORING
# ==============================================================================

class RealtimeFileHandler(FileSystemEventHandler if HAS_WATCHDOG else object):
    """
    Handler yang dipanggil watchdog setiap kali ada file baru/berubah di
    scan_paths. Begitu event terjadi, file langsung diklasifikasi dan
    dievaluasi kebijakannya -- tidak perlu menunggu scan terjadwal lagi.
    """

    def __init__(self, agent):
        if HAS_WATCHDOG:
            super().__init__()
        self.agent = agent

    def _handle(self, file_path, event_type):
        if not os.path.isfile(file_path):
            return
        ext = os.path.splitext(file_path)[1].lower()
        if ext not in tuple(e.lower() for e in self.agent.config["file_extensions_to_scan"]):
            return

        label, detected_types = self.agent.classifier.classify(file_path)
        tipe_str = ", ".join(detected_types) if detected_types else "-"
        print(f"\n[REALTIME:{event_type}] {file_path} -> label={label} (terdeteksi: {tipe_str})")

        # Event file baru/berubah di disk kita perlakukan sebagai channel "simpan_lokal".
        # getpass.getuser() dipakai (bukan os.getlogin()) karena tetap aman dipanggil
        # walau tidak ada terminal interaktif (mis. saat jalan sebagai service/daemon).
        self.agent.process_event(user=self._get_current_user(),
                                  file_path=file_path, label=label,
                                  detected_types=detected_types, channel="simpan_lokal")

    @staticmethod
    def _get_current_user():
        try:
            return getpass.getuser()
        except Exception:
            return "unknown_user"

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path, "dibuat")

    def on_modified(self, event):
        if not event.is_directory:
            self._handle(event.src_path, "diubah")


class RealtimeMonitor:
    """
    Menjalankan pemantauan terus-menerus (bukan sekali jalan lagi) atas
    scan_paths. Dua mode tersedia:
      - watchdog (disarankan): event-driven, bereaksi seketika ada perubahan
      - polling fallback: kalau watchdog tidak terpasang, scan ulang tiap N detik
    """

    def __init__(self, agent, poll_interval_seconds=10):
        self.agent = agent
        self.poll_interval = poll_interval_seconds

    def run(self):
        if HAS_WATCHDOG:
            self._run_watchdog()
        else:
            print("Library 'watchdog' tidak ditemukan, memakai mode polling sederhana. "
                  "Untuk realtime sungguhan: pip install watchdog")
            self._run_polling()

    def _run_watchdog(self):
        print(f"=== REALTIME MONITORING (watchdog) aktif. Memantau: {self.agent.config['scan_paths']} ===")
        print("Tekan Ctrl+C untuk berhenti.")
        observer = Observer()
        handler = RealtimeFileHandler(self.agent)
        for path in self.agent.config["scan_paths"]:
            if os.path.exists(path):
                observer.schedule(handler, path, recursive=True)
        observer.start()
        try:
            while True:
                time.sleep(1)
                # Fitur 7 tetap jalan berkala meski mode realtime
                self.agent.anomaly.print_alerts()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            observer.stop()
            print("\nRealtime monitoring dihentikan oleh user.")
        observer.join()

    def _run_polling(self):
        """Fallback tanpa watchdog: scan ulang seluruh file setiap poll_interval detik."""
        seen_mtimes = {}
        try:
            while True:
                files = self.agent.classifier.discover_files()
                for file_path in files:
                    mtime = os.path.getmtime(file_path)
                    if seen_mtimes.get(file_path) != mtime:
                        seen_mtimes[file_path] = mtime
                        label, detected_types = self.agent.classifier.classify(file_path)
                        print(f"\n[POLLING] {file_path} -> label={label}")
                        self.agent.process_event(user=RealtimeFileHandler._get_current_user(),
                                                  file_path=file_path,
                                                  label=label, detected_types=detected_types,
                                                  channel="simpan_lokal")
                self.agent.anomaly.print_alerts()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            print("\nPolling monitoring dihentikan oleh user.")


# ==============================================================================
# ORKESTRASI: MENYATUKAN SEMUA MODUL MENJADI SATU "AGENT"
# ==============================================================================

def _file_user(path, default):
    """CAKRA-85 (CAKRA-82 N23): di Linux agent root melayani semua pengguna; event
    file dicatat atas nama pemilik file, bukan pengguna login pertama."""
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            import cakra_platform
            return cakra_platform.user_for_path(path) or default
        except Exception:
            return default
    if sys.platform == "darwin" and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:  # CAKRA-86: LaunchDaemon root di macOS, sama dengan Linux
            import cakra_platform
            return cakra_platform.mac_user_for_path(path) or default
        except Exception:
            return default
    return default


def mac_full_disk_access(user=None, home_fn=None, listdir=os.listdir):
    """CAKRA-86: (ok, keterangan). macOS (TCC) menolak root daemon membaca
    Documents/Desktop/Downloads tanpa Full Disk Access; listdir memberi
    PermissionError (EPERM) walau root."""
    try:
        import cakra_platform
        user = user if user is not None else cakra_platform.mac_active_user()
    except Exception:
        user = user or ""
    if not user:
        return True, "tidak ada pengguna di layar; tidak bisa dicek sekarang"
    home = (home_fn or (lambda u: os.path.join("/Users", u)))(user)
    denied = []
    for sub in ("Documents", "Desktop", "Downloads"):
        path = os.path.join(home, sub)
        try:
            listdir(path)
        except PermissionError:
            denied.append(sub)
        except OSError:
            pass
    if denied:
        exe = os.path.realpath(sys.executable)
        return False, ("ditolak macOS untuk %s/%s: beri Akses Disk Penuh ke %s"
                       % (home, ",".join(denied), exe))
    return True, "folder %s terbaca" % home


def _is_privileged():
    """CAKRA-90: root (Linux/macOS) atau administrator / SYSTEM (Windows)."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _local_user():
    """Nama user endpoint yang sedang aktif.

    Service Windows berjalan sebagai LocalSystem; getpass.getuser() akan
    menghasilkan "SYSTEM" dan membuat profil risiko/insiden salah orang.
    Di Windows, ambil nama user dari sesi console aktif lebih dulu.
    """
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            wtsapi = ctypes.WinDLL("wtsapi32")
            wtsapi.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
            wtsapi.WTSQuerySessionInformationW.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(ctypes.c_wchar_p),
                ctypes.POINTER(wintypes.DWORD)]
            wtsapi.WTSQuerySessionInformationW.restype = wintypes.BOOL
            wtsapi.WTSFreeMemory.argtypes = [ctypes.c_void_p]
            wtsapi.WTSFreeMemory.restype = None
            sid = int(wtsapi.WTSGetActiveConsoleSessionId())
            if sid != 0xFFFFFFFF:
                buf = ctypes.c_wchar_p()
                size = wintypes.DWORD()
                # WTSUserName = 5
                ok = wtsapi.WTSQuerySessionInformationW(
                    None, sid, 5, ctypes.byref(buf), ctypes.byref(size))
                if ok:
                    try:
                        name = str(buf.value or "").strip()
                        if name:
                            return name
                    finally:
                        wtsapi.WTSFreeMemory(buf)
        except Exception:
            pass
    elif sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        # CAKRA-65: daemon systemd berjalan sebagai root; ambil pengguna sesi grafis
        try:
            import cakra_platform
            name = cakra_platform.active_user()
            if name:
                return name
        except Exception:
            pass
    elif sys.platform == "darwin" and hasattr(os, "geteuid") and os.geteuid() == 0:
        # CAKRA-86: LaunchDaemon root; pengguna di layar = pemilik /dev/console
        try:
            import cakra_platform
            name = cakra_platform.mac_active_user()
            if name:
                return name
        except Exception:
            pass
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "local"


class DLPAgent:
    """Kelas utama yang menyatukan ketujuh fitur menjadi satu alur kerja."""

    def __init__(self, config_path="dlp_config.json"):
        self.config_path = config_path
        self.config = load_config(config_path)
        self.conn = init_db(self.config["actions_config"]["log_db_path"])
        self.activity_hash_chain = bool(self.config.get("activity_hash_chain", True))

        # CAKRA-35: nilai dari file lokal, dasar sebelum kebijakan panel diterapkan
        self.local_config = copy.deepcopy(self.config)
        self.inspector = ContentInspector(self.config)
        self.classifier = DataClassifier(self.config, self.inspector)
        self.policy = PolicyEngine(self.config)
        self.policy_engine = None
        self._policy_engine_hash = ""
        self.actions = ActionHandler(self.config, self.conn)
        self.endpoint = EndpointControl(self.config)
        self.os_enforcer = OSEndpointEnforcer(self.config)
        self.reporter = Reporter(self.conn, self.config["actions_config"]["report_dir"])
        self.anomaly = AnomalyDetector(self.config, self.conn)
        # Skor Siaga (S/J/P/W) + aturan kapan sebuah temuan dicatat sebagai insiden.
        self.scoring = ScoringEngine(self.config, self.conn) if HAS_SCORING else None

        # --- Integrasi server Cakra + vektor endpoint (port dari agent lama) ---
        # State dir menampung antrean offline (queue.jsonl) dan cache dedup.
        self.state_dir = self.config.get("agent_state_dir") or os.path.join(
            os.path.dirname(os.path.abspath(config_path)), "state")
        os.makedirs(self.state_dir, exist_ok=True)
        if HAS_VECTORS:
            try:
                UsbWriteProtect.set_state_path(
                    os.path.join(self.state_dir, "usb_state.json"))
            except Exception:
                pass
        if HAS_POLICY_ENGINE:
            self._reload_policy_engine()
        self._dedup_path = os.path.join(self.state_dir, "dedup.json")
        self._dedup = self._load_dedup()   # kunci sebelum 2.6 (hanya dibaca)
        self.shipper = None
        self.vectors = None
        if HAS_SHIPPER:
            self.shipper = CakraShipper(self.config, self.state_dir,
                                        log_fn=lambda *a: print(*a))
        # Canary registry + chain detector membaca state/visibility yang sama
        # dengan scanner; bila modul tidak tersedia agent tetap jalan.
        self.canary = (CanaryRegistry(self.config, config_path)
                       if HAS_CANARY else None)
        self.chain = (ChainDetector(self.config, self.conn, config_path)
                      if HAS_CHAIN else None)
        # CAKRA-32: file hash + local index of earlier places (origin)
        max_mb = float(self.config.get("max_file_mb", 8))
        self.hashes = data_flow.HashCache(
            float(self.config.get("hash_max_mb", max_mb)) * 1024 * 1024)
        self.origins = data_flow.OriginIndex(
            self.state_dir, int(self.config.get("origin_index_max", 20000)))
        # Inspection result per (path, size, mtime): an unchanged file is not
        # read again every cycle.
        self._inspected = {}
        # CAKRA-39: CPU cap for the scan loop (cpu_max_percent from the policy)
        self.throttle = scan_limits.Throttle(self.config.get("cpu_max_percent", 25))
        self.watcher = None
        # CAKRA-81: print guard di daemon (job ditahan sampai selesai diperiksa)
        self._print_seen = {}
        self._print_paused = {}
        self._print_cancelled = set()
        # CAKRA-35: kebijakan terakhir yang valid dari panel (bila ada) langsung
        # dipakai, juga saat panel tidak terjangkau.
        self.policy_store = agent_policy.PolicyStore(self.state_dir, self.config,
                                                     log_fn=lambda *a: print(*a))
        if self.policy_store.policy:
            self.config = agent_policy.apply_to_config(self.config, self.local_config,
                                                       self.policy_store.policy,
                                                       self.policy_store.encryption)
        # CAKRA-39: pipeline deteksi bertahap + log keputusan + dedup baru
        self.decisions = dlp_detect.DecisionRecorder(
            self.state_dir, self.config.get("decision_log_max_mb", 4))
        self.deduper = dlp_detect.Deduper(
            os.path.join(self.state_dir, "dedup2.json"),
            dlp_detect.setting(self.config, "dedup_window_seconds"))
        self._build_detector()
        self._build_vectors()
        # CAKRA-63: set kebijakan USB terakhir yang valid langsung berlaku lagi
        # saat start (USB yang diblokir tetap diblokir walau panel mati).
        self.usb_policy = None
        if HAS_USB_POLICY:
            try:
                self.usb_policy = usb_policy.UsbPolicyManager(
                    self.state_dir, self.config,
                    pin_fn=lambda: (self.policy_store.current or {}).get("key_sha256", ""),
                    tenant_fn=lambda: (self.policy_store.current or {}).get("tenant", ""),
                    log_fn=lambda *a: print(*a))
                self._apply_usb_policy_set(changed=True)
            except Exception as e:
                print("[usb-policy] tidak aktif: %s" % e)
                self.usb_policy = None
        self.usb_block = None
        if self.usb_policy is not None and usb_block_events is not None:
            try:
                self.usb_block = usb_block_events.UsbBlockReporter(
                    self.state_dir, self.config, log_fn=lambda *a: print(*a))
            except Exception as e:
                print("[usb-block] tidak aktif: %s" % e)
        self.malware = self._make_malware_guard()
        self.uninstall = None
        if uninstall_guard is not None:   # CAKRA-66
            try:
                self.uninstall = uninstall_guard.CodeStore(
                    self.state_dir, self.config,
                    pin_fn=lambda: self.policy_store.trusted_key(),
                    tenant_fn=lambda: (self.policy_store.current or {}).get("tenant", ""),
                    log_fn=lambda *a: print(*a))
            except Exception as e:
                print("[uninstall] tidak aktif: %s" % e)

    def _make_malware_guard(self):
        """CAKRA-79: USB dicolok -> pindai -> karantina -> alert (malware/). Worker
        baru jalan di run_daemon; gagal dibuat = agent tetap jalan tanpa fitur ini."""
        if not HAS_MALWARE or (self.config.get("malware") or {}).get("enabled") is False:
            return None
        try:
            return MalwareGuard(
                self.config, self.state_dir, shipper=self.shipper,
                pin_fn=lambda: self.policy_store.trusted_key(),
                tenant_fn=lambda: (self.policy_store.current or {}).get("tenant", ""),
                log_fn=lambda *a: print(*a))
        except Exception as e:
            print("[malware] tidak aktif: %s" % e)
            return None

    def _malware_tick(self):
        self._watermark_guard_tick()
        if self.malware is None:
            return
        try:
            self.malware.tick(self.watch_roots())
        except Exception as e:
            print(f"[malware] tick gagal: {e}")

    def _watermark_guard_tick(self, now=None):
        """CAKRA-85 (CAKRA-82 N25): overlay watermark berjalan sebagai pengguna;
        service memeriksa sendiri prosesnya dan melapor ke panel bila hilang."""
        if sys.platform != "win32" and not sys.platform.startswith("linux") \
                and not getattr(self, "_wm_guard_force", False):   # CAKRA-87: Linux juga
            return None
        try:
            import cakra_watermark
            guard = getattr(self, "_wm_guard", None)
            if guard is None:
                guard = self._wm_guard = cakra_watermark.OverlayGuard()
            wm = ((getattr(self, "policy_store", None) and self.policy_store.policy) or {}) \
                .get("watermark")
            res = guard.check(wm, self.agent_host(), _local_user(), now=now)
            if res["report"]:
                print("[watermark] %s" % res["detail"])
                ev = agent_health.health_event(
                    self.shipper, "watermark_missing", "Watermark layar tidak berjalan",
                    res["detail"], severity="medium", user=_local_user())
                if agent_health.send(self.shipper, ev) and self.shipper:
                    self.shipper.flush()
            return res
        except Exception as e:
            print(f"[watermark] cek overlay gagal: {e}")
            return None

    def _apply_usb_policy_set(self, changed=False):
        """CAKRA-63: isi policy_engine dari set panel (bila berubah) lalu
        terapkan kontrol perangkat. Dipanggil saat start, setiap config pull
        dan secara berkala di daemon (USB yang baru dicolok)."""
        mgr = self.usb_policy
        if mgr is None:
            return None
        if changed and mgr.enabled and mgr.store.current is not None:
            self.config["policy_engine"] = mgr.store.engine_config(
                self.config.get("policy_engine"))
            if HAS_POLICY_ENGINE:
                self._reload_policy_engine()
        return mgr.enforce(self.config, audit=self.audit_mode())

    def _config_pull_headers(self):
        headers = dict(self.policy_store.headers())
        if self.usb_policy is not None:
            headers.update(self.usb_policy.headers())
        if getattr(self, "malware", None) is not None:
            headers.update(self.malware.headers())
        if getattr(self, "desktop_session", False) and sys.platform.startswith("linux"):
            headers.update(_linux_desktop_headers(self.config))   # CAKRA-87
        if getattr(self, "updater", None) is not None:   # CAKRA-90
            headers.update(self.updater.headers())
        return headers

    def _start_updater(self):
        """CAKRA-90: hanya daemon root / SYSTEM yang memasang update; sesi pengguna
        dan agen tanpa hak admin mengabaikan entri update dari panel."""
        if cakra_updater is None or getattr(self, "updater", None) is not None \
                or not self.shipper or self.config.get("auto_update") is False:
            return None
        if not _is_privileged():
            return None
        try:
            self.updater = cakra_updater.Updater(
                self.config, self.state_dir, shipper=self.shipper,
                pin_fn=lambda: self.policy_store.trusted_key(),
                tenant_fn=lambda: (self.policy_store.current or {}).get("tenant", ""),
                log_fn=lambda *a: print(*a))
        except Exception as e:
            print("[update] tidak aktif: %s" % e)
            self.updater = None
        return self.updater

    def _build_detector(self):
        """Detector + jendela dedup dari config saat ini (dibangun ulang bila
        kebijakan panel berubah)."""
        self.detector = dlp_detect.Detector(self.config)
        self._recorded = set()
        self.deduper.window = int(dlp_detect.setting(self.config, "dedup_window_seconds"))
        self._inspected = {}

    def _build_vectors(self):
        """Scanner per vektor dari config saat ini (dibangun ulang bila
        kebijakan panel mengubah folder atau jenis file)."""
        if not HAS_VECTORS:
            return
        exts = set(self.config.get("file_extensions_to_scan") or [])
        max_files = int(self.config.get("max_tree_files", 800))
        watch_paths = list(self.config.get("watch_paths")
                           or self.config.get("scan_paths") or [])
        # Canary default ada di data/canary (di luar watch path user);
        # pastikan scanner lokal ikut memindainya, termasuk file yang
        # di-rename ke ekstensi asing.
        canary_roots = []
        if (self.canary and self.canary.enabled
                and os.path.isdir(self.canary.directory)):
            seen = {os.path.normcase(os.path.abspath(p)) for p in watch_paths}
            key = os.path.normcase(os.path.abspath(self.canary.directory))
            if key not in seen:
                watch_paths.append(self.canary.directory)
            canary_roots.append(self.canary.directory)
        # Vektor berisiko tinggi (USB/cloud/network) memindai file tanpa
        # peduli ekstensi; extract_text menebak format dari magic bytes.
        unknown = bool(self.config.get("scan_unknown_high_risk", True))
        clip = ClipboardScanner()
        # CAKRA-81: loop --clipboard-watch hanya memeriksa clipboard yang berubah
        clip.only_changes = bool(self.config.get("clipboard_only_changes", False))
        self.vectors = {
            "clipboard": clip,
            "removable": RemovableScanner(exts=exts, max_files=max_files,
                                          include_unknown=unknown),
            "print": PrintScanner(),
            "cloud": CloudScanner(self.config.get("cloud_paths"), exts=exts,
                                  max_files=max_files, include_unknown=unknown),
            "network": NetworkScanner(self.config.get("network_paths"), exts=exts,
                                      max_files=max_files,
                                      include_unknown=unknown),
            "document": DocumentProcessScanner(exts=exts),
            # CAKRA-67: aplikasi chat desktop (hanya bermakna di task sesi pengguna)
            "chatapp": chat_guard.ChatAppScanner(
                clipboard=clip, exts=exts, cfg=self.config.get("chat_apps"),
                files_interval=float(self.config.get("chat_files_interval", 10)),
                cache_folders=self._chat_cache_folders()),
            "local": WatchPathScanner(watch_paths, exts=exts,
                                      max_files=max_files,
                                      include_unknown=bool(self.config.get(
                                          "scan_unknown_watch", False)),
                                      unknown_roots=canary_roots),
        }
        if self.watcher is not None:
            self.watcher.exts = {e.lower() for e in exts} if exts else self.watcher.exts

    def enabled_vectors(self):
        """Vektor yang tidak dimatikan kebijakan panel."""
        channels = self.config.get("policy_channels") or {}
        off = set()
        if self.chat_action() == "off":   # CAKRA-67
            off.add("chatapp")
        return [n for n in (self.vectors or {}) if channels.get(n, True) and n not in off]

    # ------------------------------------------------------------------
    # CAKRA-67: aplikasi chat desktop
    # ------------------------------------------------------------------
    def chat_action(self):
        """block | report | local | off dari kebijakan panel (chat_apps.action)."""
        return chat_guard.normalize(self.config.get("chat_apps"))["action"]

    def _chat_cache_folders(self):
        """Folder kiriman bawaan + chat_app_folders dari dlp_config.json lokal
        ({"WhatsApp Desktop": ["D:\\WA"]})."""
        folders = {k: list(v) for k, v in chat_guard.default_cache_folders().items()}
        extra = self.config.get("chat_app_folders")
        if isinstance(extra, dict):
            for app, paths in extra.items():
                if isinstance(paths, list):
                    folders.setdefault(str(app), []).extend(str(p) for p in paths if p)
        return folders

    def _allowed_path(self, path):
        """Folder yang dikecualikan panel (path_exclusions + allowed_paths
        lama): tidak dipindai, tidak dilaporkan."""
        return dlp_detect.excluded(self.config, path) is not None

    # ------------------------------------------------------------------
    # CAKRA-39: mode audit, fail mode, catatan keputusan
    # ------------------------------------------------------------------
    def agent_host(self):
        return (self.shipper.host if self.shipper else platform.node()) or ""

    def audit_mode(self):
        """audit_mode di kebijakan, atau PC ini ada di audit_hosts: deteksi +
        lapor saja, tidak pernah memblokir."""
        if self.config.get("audit_mode"):
            return True
        hosts = {str(h).strip().lower() for h in self.config.get("audit_hosts") or []}
        return self.agent_host().strip().lower() in hosts

    def fail_code(self, activity):
        """Reason code saat pemindaian satu file gagal (bawaan: fail open)."""
        fm = self.config.get("fail_mode") or {}
        if not isinstance(fm, dict):
            fm = {}
        if str(fm.get(activity, fm.get("default", "open"))).lower() == "closed":
            return dlp_detect.SCAN_ERROR_FAIL_CLOSED
        return dlp_detect.SCAN_ERROR_FAIL_OPEN

    def _decide(self, codes, cand, decision=None):
        """Catat satu keputusan. File yang tidak berubah dengan keputusan yang
        sama tidak dicatat lagi tiap siklus (statistik tidak bising)."""
        decision = decision or {}
        path = cand.get("path", "")
        if cand.get("text") is not None:
            ident = dlp_detect.content_sha256(cand["text"])
        else:
            ident = "%s|%s" % (self._safe_size(path), self._mtime(path))
        memo = (str(path), ident, cand.get("dest_type", ""), tuple(codes))
        if memo in self._recorded:
            return
        if len(self._recorded) >= 50000:
            self._recorded.clear()
        self._recorded.add(memo)
        self.decisions.record(codes, path=cand.get("path", ""),
                              activity=cand.get("dest_type", ""),
                              score=decision.get("score"),
                              data_class=decision.get("data_class", ""),
                              evidence=decision.get("evidence", ""))

    def _extract(self, path):
        """(teks, None) atau (None, reason code). dlp_document dulu (DOCX/XLSX/
        PPTX/PDF/ODF/RTF/EML/ZIP), lalu pembaca lama sebagai cadangan."""
        if HAS_DOCUMENT_EXTRACTOR:
            doc = _extract_document(
                path,
                max_bytes=int(float(self.config.get("max_file_mb", 8)) * 1024 * 1024),
                ocr=bool(self.config.get("ocr_enabled", False)),
                ocr_lang=str(self.config.get("ocr_lang", "eng")),
                max_pages=int(self.config.get("max_document_pages", 200)),
                max_sheets=int(self.config.get("max_document_sheets", 100)),
                max_cells=int(self.config.get("max_document_cells", 250000)),
                max_slides=int(self.config.get("max_document_slides", 200)),
                allow_external_tools=bool(self.config.get("document_external_tools", False)))
            if doc.status == "ok":
                return doc.text, None
            if doc.status == "no_text":
                return "", None
            if doc.status == "too_large":
                return None, dlp_detect.FILE_TOO_LARGE
            if doc.status in ("zip_bomb", "error", "encrypted_or_error", "not_file"):
                return None, dlp_detect.EXTRACT_FAILED
        text = self.inspector.extract_text(path)
        if text is not None:
            return text, None
        ext = os.path.splitext(str(path))[1].lower()
        if ext in (".txt", ".csv", ".log", ".json", ".md", ".docx", ".pdf", ".xlsx",
                   ".pptx"):
            return None, dlp_detect.EXTRACT_FAILED
        return None, dlp_detect.EXTRACT_UNSUPPORTED

    # ------------------------------------------------------------------
    # Dedup (jendela waktu) — supaya event yang sama tidak dikirim berulang.
    # ------------------------------------------------------------------
    def _load_dedup(self):
        try:
            with open(self._dedup_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_dedup(self):
        try:
            with open(self._dedup_path, "w", encoding="utf-8") as f:
                json.dump(self._dedup, f)
        except Exception:
            pass

    def _dedup_key(self, dest_type, path, validators, content=None):
        """Dedup berbasis isi boleh menyatukan salinan file yang sama di cache,
        tetapi TIDAK boleh menyatukan channel berbeda: file yang sama bisa
        dicopy ke USB lalu di-upload ke web dalam 6 jam dan keduanya adalah
        peristiwa DLP yang terpisah."""
        if bool(self.config.get("dedup_content_only", True)) and content:
            sample = str(content)[:65536]
            raw = "%s|content|%s|%s|%s" % (
                dest_type, ",".join(sorted(validators)), len(sample),
                hashlib.sha256(sample.encode("utf-8", "replace")).hexdigest())
            return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        raw = "%s|%s|%s" % (dest_type, str(path).lower(), ",".join(sorted(validators)))
        if content:
            sample = str(content)[:65536]
            raw += "|%s|%s" % (len(sample), hashlib.sha256(
                sample.encode("utf-8", "replace")).hexdigest())
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()

    @staticmethod
    def _legacy_dedup_key(dest_type, path, validators, extra=""):
        """Kunci dedup agent 2.4-2.5 (state/dedup.json): path + validator
        [+ hash file]. Hanya dipakai _legacy_dup supaya upgrade tidak mengirim
        ulang semuanya."""
        raw = "%s|%s|%s" % (dest_type, str(path).lower(), ",".join(sorted(validators)))
        if extra:
            raw += "|" + extra
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()

    def _is_dup(self, key):
        hours = float(self.config.get("dedup_hours", 6))
        ts = self._dedup.get(key)
        if ts is None:
            return False
        return (time.time() - float(ts)) < hours * 3600

    def _mark_dup(self, key):
        self._dedup[key] = time.time()
        # pangkas entri kedaluwarsa supaya file tidak membesar
        cutoff = time.time() - float(self.config.get("dedup_hours", 6)) * 3600
        self._dedup = {k: v for k, v in self._dedup.items() if float(v) >= cutoff}
        self._save_dedup()

    # --- Fitur 1 & 2: scan dan klasifikasi seluruh file ---
    def run_discovery_scan(self):
        print("=== TAHAP 1-2: PENEMUAN & KLASIFIKASI DATA ===")
        files = self.classifier.discover_files()
        if not files:
            print(f"Tidak ada file ditemukan di scan_paths. "
                  f"Pastikan path berikut ada dan berisi file: {self.config['scan_paths']}")
            return []

        results = []
        for file_path in files:
            label, detected_types = self.classifier.classify(file_path)
            results.append((file_path, label, detected_types))
            tipe_str = ", ".join(detected_types) if detected_types else "-"
            print(f"  [{label:<8}] {file_path}  (terdeteksi: {tipe_str})")
        return results

    # --- Fitur 3, 4, 5: evaluasi kebijakan + eksekusi tindakan untuk satu event ---
    def process_event(self, user, file_path, label, detected_types, channel):
        """
        Mensimulasikan satu kejadian, misalnya "user mencoba upload file ke web".
        Ini fungsi inti yang dipanggil tiap kali ada aktivitas yang perlu dicek.
        """
        # Fitur 5: cek dulu di level endpoint control
        if not self.endpoint.is_allowed(label, channel):
            action, rule_name = "block", f"Kebijakan endpoint: {channel} diblokir untuk label {label}"
        else:
            # Fitur 3: baru evaluasi kebijakan umum
            action, rule_name = self.policy.evaluate(label, channel)

        # Fitur 4: eksekusi tindakan
        detail = self.actions.execute(action, user, file_path, label, detected_types, channel, rule_name)
        print(f"  [{action.upper():<8}] user={user} | file={file_path} | label={label} | channel={channel}\n"
              f"            -> {detail}")
        return action

    def run_event_simulation(self, scanned_files):
        """
        Contoh simulasi beberapa event memakai hasil scan.
        SILAKAN DICUSTOM: ganti daftar events ini dengan event nyata dari
        integrasi email gateway, proxy, atau agent endpoint sungguhan.
        """
        print("\n=== TAHAP 3-5: SIMULASI EVENT + KEBIJAKAN + TINDAKAN ===")
        if not scanned_files:
            print("Tidak ada file hasil scan untuk disimulasikan.")
            return

        # contoh skenario: ambil beberapa file pertama, uji ke berbagai channel
        demo_channels = ["email_eksternal", "usb", "upload_web", "simpan_lokal"]
        demo_users = ["andi.hr", "budi.finance", "citra.marketing"]

        for i, (file_path, label, detected_types) in enumerate(scanned_files):
            user = demo_users[i % len(demo_users)]
            channel = demo_channels[i % len(demo_channels)]
            self.process_event(user, file_path, label, detected_types, channel)

    # --- Fitur 6: laporan ---
    def run_report(self):
        print("\n=== TAHAP 6: MONITORING & LAPORAN ===")
        self.reporter.print_summary()
        csv_path = self.reporter.export_csv()
        print(f"\nLaporan lengkap diekspor ke: {csv_path}")

    # --- Fitur 7: anomaly detection ---
    def run_anomaly_check(self):
        print("\n=== TAHAP 7: DETEKSI PERILAKU MENCURIGAKAN ===")
        self.anomaly.print_alerts()

    # --- FITUR BARU: enforcement USB nyata di OS yang sedang berjalan ---
    def run_usb_enforcement(self, block: bool):
        print(f"\n=== ENFORCEMENT ENDPOINT NYATA (OS terdeteksi: {CURRENT_OS}) ===")
        result = self.os_enforcer.apply_usb_policy(block=block)
        print(f"  Status : {result['status']}")
        print(f"  Detail : {result['detail']}")
        if result["status"] == "error":
            print("  Catatan: fitur ini butuh hak Administrator (Windows) / root (Linux, macOS).")
        return result

    # --- FITUR BARU: realtime monitoring ---
    def run_watch(self, poll_interval_seconds=10):
        monitor = RealtimeMonitor(self, poll_interval_seconds=poll_interval_seconds)
        monitor.run()

    # ------------------------------------------------------------------
    # Integrasi endpoint nyata + kirim ke server Cakra (port dari agent lama)
    # ------------------------------------------------------------------
    def run_endpoint(self, ship=True, vectors=None, apply_prevent=False, paths=None):
        """
        Pindai semua vektor endpoint, deteksi data sensitif, lalu:
          - catat ke log lokal (fitur yang sudah ada), dan
          - bila ship=True dan shipper terkonfigurasi, kirim event ke server Cakra.

        paths=[...] memindai hanya file itu (dipakai notifikasi file system);
        vektornya ditentukan dari folder tempat file berada.
        apply_prevent=True + mode prevent akan mencoba tindakan blokir lokal
        (USB write-protect untuk removable, dst.) sesuai endpoint_control config.
        Mengembalikan ringkasan {scanned, hits, shipped, by_vector}.
        """
        if not HAS_VECTORS or not self.vectors:
            print("Modul endpoint_vectors tidak tersedia.")
            return {"scanned": 0, "hits": 0, "shipped": 0, "incidents": 0,
                    "canaries": 0, "chains": 0, "telemetry_gaps": 0,
                    "canary_status": None, "chain_status": None, "by_vector": {}}

        mode = str(self.config.get("mode", "detect")).lower()
        enabled = self.enabled_vectors()
        selected = [v for v in (vectors or list(self.vectors.keys())) if v in enabled]
        # Daftar destination yang boleh diblokir server (None = belum sinkron)
        server_prevent = self.config.get("server_prevent_destinations")
        server_report = self.config.get("server_report_destinations")
        summary = {"scanned": 0, "hits": 0, "suppressed": 0, "shipped": 0,
                   "incidents": 0, "uninspectable": 0, "oversize": 0,
                   "canaries": 0, "chains": 0, "telemetry_gaps": 0,
                   "canary_status": None, "chain_status": None, "by_vector": {}}
        session_user = user = _local_user()
        batch = []
        incident_ids = set()
        if self.canary:
            summary["canary_status"] = self.canary.health()
        max_bytes = float(self.config.get("max_file_mb", 8)) * 1024 * 1024

        # Tahap 1: kumpulkan kandidat semua vektor dan catat hash tiap file di
        # indeks asal, supaya salinan yang muncul di siklus yang sama (folder
        # -> USB) sudah tahu tempat asalnya.
        gathered = []
        for name in selected:
            summary["by_vector"][name] = 0
        if paths is not None:
            gathered = self._candidates_for_paths(paths, selected)
        else:
            for name in selected:
                scanner = self.vectors.get(name)
                if scanner is None:
                    continue
                try:
                    cands = scanner.candidates()
                except Exception as e:
                    print(f"  [vector:{name}] error: {e}")
                    cands = []
                gathered.extend((name, c) for c in cands)
        kept = []
        for n, c in gathered:   # CAKRA-39 tahap 1: cakupan + pengecualian folder
            hit = dlp_detect.scope_check(self.config, c["path"]) \
                if c.get("text") is None else dlp_detect.excluded(self.config, c["path"])
            if hit:
                self._decide([hit[0]], c)
            else:
                kept.append((n, c))
        gathered = kept
        for name, cand in gathered:
            path = cand["path"]
            if cand["dest_type"] in ("clipboard", "chatapp") and cand.get("text") is not None:
                cand["owner_app"] = data_flow.clipboard_owner_app()
            if cand.get("text") is not None or str(path).startswith(("clipboard://", "printjob://")):
                continue
            if cand["dest_type"] == "print":
                continue
            if self._safe_size(path) > max_bytes:
                cand["skip"] = True
                continue
            cand["sha256"] = self.hashes.get(path)
            if cand["sha256"] and cand["dest_type"] in data_flow.SOURCE_KINDS:
                self.origins.see(cand["sha256"], path, cand["dest_type"])

        # Tahap 2: ekstraksi -> validasi -> konteks -> skor -> dedup (CAKRA-39)
        now = time.time()
        bucket = dlp_detect.window_bucket(
            now, dlp_detect.setting(self.config, "dedup_window_seconds"))
        audit = self.audit_mode()
        for name, cand in gathered:
            summary["by_vector"].setdefault(name, 0)
            if cand.get("skip"):
                summary["oversize"] += 1
                self._decide([dlp_detect.FILE_TOO_LARGE], cand)
                continue
            path = cand["path"]
            user = _file_user(path, session_user)   # CAKRA-85: Linux, pemilik file
            activity = cand["dest_type"]
            summary["scanned"] += 1
            self._throttle_tick()  # CAKRA-39: stay under cpu_max_percent
            try:
                finding = self._inspect(cand)
            except Exception as e:  # satu file gagal tidak menghentikan scan
                code = getattr(e, "reason", "")   # mis. FILE_TIMEOUT dari batas scan
                if not (isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]{1,32}", code)):
                    code = self.fail_code(activity)
                print(f"  [scan] {path}: {code} ({type(e).__name__})")
                self._decide([code], cand)
                if code == dlp_detect.SCAN_ERROR_FAIL_CLOSED and apply_prevent \
                        and mode == "prevent" and not audit:
                    self._apply_local_prevent(cand, "Rahasia")
                continue
            decision = (finding or {}).get("decision") or {
                "passed": False, "reason_codes": [dlp_detect.NO_MATCH]}
            if not finding or not finding["verdict"]:
                self._decide(decision["reason_codes"], cand, decision)
                # Uninspectable document: catat sekali agar celah evasion
                # (file terenkripsi/rusak) terlihat, tanpa membanjiri log.
                if (activity != "clipboard" and bool(self.config.get("log_uninspectable", True))
                        and any(c in (dlp_detect.EXTRACT_FAILED, dlp_detect.EXTRACT_UNSUPPORTED,
                                      dlp_detect.FILE_TIMEOUT) for c in decision["reason_codes"])):
                    status = self.inspector.document_status(path)
                    if status not in ("ok", "no_text"):
                        summary["uninspectable"] += 1
                        label = self.classifier.classify_by_folder(path)
                        channel = self._channel_for(activity)
                        ikey = self._dedup_key("inspect", path, [status, "inspect_failed"])
                        if self._is_dup(ikey):
                            continue
                        fail_closed = (mode == "prevent" and not audit
                                       and bool(self.config.get("block_encrypted_docs", False))
                                       and status in ("encrypted_or_error", "zip_bomb", "error"))
                        if fail_closed:
                            scoring = self.scoring.evaluate(
                                user=user, label=label, channel=channel,
                                dest_type=activity, validators=[status]) if self.scoring else {}
                            scoring["score"] = max(75, int(scoring.get("score") or 0))
                            scoring["incident"] = True
                            scoring["recommended_action"] = "block"
                            scoring["incident_id"] = scoring.get("incident_id") or new_incident_id()
                            rule_name = "endpoint-uninspectable:%s" % status
                            if apply_prevent:
                                rule_name += " | %s" % self._apply_local_prevent(cand, label)
                            content = self._sha256_file(path) or dlp_detect.content_sha256(
                                "%s|%s|%s" % (os.path.normcase(os.path.abspath(path)),
                                              self._safe_size(path), self._mtime(path)))
                            write_log(self.conn, user, path, label, [status], channel,
                                      "block", detail=rule_name, risk_score=scoring["score"],
                                      incident=True, incident_id=scoring["incident_id"],
                                      content_hash=content, hash_chain=self.activity_hash_chain)
                            summary["hits"] += 1
                            summary["by_vector"][name] += 1
                            if scoring["incident_id"] not in incident_ids:
                                summary["incidents"] += 1
                                incident_ids.add(scoring["incident_id"])
                        else:
                            write_log(self.conn, user, path, label, [], channel,
                                      "inspect_failed", detail="status=%s" % status,
                                      risk_score=0, incident=False,
                                      hash_chain=self.activity_hash_chain)
                        self._mark_dup(ikey)
                continue

            canary_entry = finding.get("canary_entry")
            if canary_entry:
                content = finding.get("content_sha256") or cand.get("sha256") or ""
                if not content and cand.get("text") is not None:
                    content = dlp_detect.content_sha256(cand["text"])
                if not content:
                    content = self._sha256_file(path)
                repeat_hours = float(self.canary.section.get("repeat_hours", 1) or 0)
                key = None
                if repeat_hours > 0:
                    rbucket = int(time.time() // (repeat_hours * 3600))
                    key = self._dedup_key("canary", path, ["canary"],
                                          "%s|%s" % (canary_entry.get("token") or content,
                                                     rbucket))
                if key and self._is_dup(key):
                    continue
                summary["canaries"] += 1
                summary["hits"] += 1
                summary["by_vector"][name] += 1
                label = str(canary_entry.get("label") or self.canary.label)
                channel = self._channel_for(activity)
                scoring = self.scoring.evaluate(
                    user=user, label=label, channel=channel, dest_type=activity,
                    validators=["canary"]) if self.scoring else {
                        "score": 100, "S": 100, "J": 90, "P": 0, "W": 10,
                        "recommended_action": "block", "reasons": ["canary"],
                        "incident": True, "incident_id": new_incident_id(),
                    }
                scoring["score"] = 100
                scoring["incident"] = True
                scoring["incident_id"] = scoring.get("incident_id") or new_incident_id()
                scoring["recommended_action"] = "block"
                scoring.setdefault("reasons", []).append("canary=%s" %
                                                         canary_entry.get("id"))
                action = "report"
                rule_name = "endpoint-canary"
                if (mode == "prevent"
                        and activity in ("removable", "clipboard", "print", "cloud", "network")
                        and self.endpoint.is_allowed(label, channel)):
                    action = "block"
                    rule_name = "endpoint-canary-prevent:%s" % activity
                if action == "block" and self.scoring and bool(
                        self.scoring.cfg.get("incident_on_block", True)):
                    self.scoring.mark_incident(scoring)
                if (apply_prevent and action == "block"
                        and finding["confidence"] >= float(
                            self.config.get("server_policy", {}).get(
                                "confidence_block", 0.95))):
                    rule_name += " | %s" % self._apply_local_prevent(cand, label)
                write_log(self.conn, user, path, label, ["canary"], channel,
                          action, detail=rule_name, risk_score=100,
                          incident=True, incident_id=scoring["incident_id"],
                          content_hash=content, hash_chain=self.activity_hash_chain)
                if ship and self.shipper:
                    ev = self.shipper.build_event(
                        finding, policy=cand["policy"], dest_type=activity,
                        destination=cand["destination"], path=path,
                        bytes_=self._safe_size(path), action=action,
                        scoring=scoring, user=user,
                        extra={"canary_id": canary_entry.get("id"),
                               "severity": "high"})
                    ev.update({
                        "event_id": dlp_detect.event_id(
                            self.agent_host(), content, activity,
                            str(cand.get("destination") or "")[:256], bucket),
                        "content_sha256": content, "activity": activity,
                        "score": 100.0, "strength": "strong",
                        "reason_codes": ["CANARY"],
                        "checks": {}, "pipeline_version": dlp_detect.PIPELINE_VERSION,
                        "audit": audit,
                    })
                    batch.append(ev)
                if key:
                    self._mark_dup(key)
                cid = str(scoring.get("incident_id") or "")
                if not cid or cid not in incident_ids:
                    summary["incidents"] += 1
                    if cid:
                        incident_ids.add(cid)
                continue

            content = cand.get("sha256") or ""
            if cand.get("text") is not None:
                content = dlp_detect.content_sha256(cand["text"])
            elif not content:   # di atas hash_max_mb: identitas dari ukuran + waktu
                content = dlp_detect.content_sha256("%s|%s|%s" % (
                    os.path.normcase(os.path.abspath(path)), self._safe_size(path),
                    self._mtime(path)))
            destination = str(cand.get("destination") or "")[:256]
            key = dlp_detect.dedup_key(content, activity, destination, bucket)
            if self._legacy_dup(cand, finding) or self.deduper.check_and_mark(key, now):
                self.deduper.check_and_mark(key, now)
                self._decide([dlp_detect.DUP_HASH], cand, decision)
                # CAKRA-81: salinan/cetak ulang data yang sama tetap dicegah;
                # hanya event-nya yang tidak dikirim dua kali.
                if (apply_prevent and mode == "prevent" and not audit
                        and decision.get("strength") == "strong"
                        and ((activity in ("clipboard", "print")
                              and (server_prevent is None or activity in server_prevent))
                             or (activity == "chatapp"
                                 and cand.get("chat_source") in ("clipboard", "cache")
                                 and self.chat_action() == "block"))):
                    label, _types = self._classify_text(path, finding["validators"])
                    self._apply_local_prevent(cand, label, finding["validators"])
                continue
            self._decide(decision["reason_codes"], cand, decision)
            summary["hits"] += 1
            summary["by_vector"][name] += 1
            # label untuk aksi lokal: gunakan klasifikasi folder/konten
            label, _types = self._classify_text(path, finding["validators"])
            channel = self._channel_for(activity)
            dest_ok = server_prevent is None or activity in server_prevent
            # Skor Siaga (S/J/P/W) tetap dicatat untuk remote gating/insiden;
            # keputusan blokir utama memakai strength pipeline 2.6.0.
            scoring = self.scoring.evaluate(
                user=user, label=label, channel=channel, dest_type=activity,
                validators=finding["validators"]) if self.scoring else {}
            risk = scoring.get("score")
            incident = bool(scoring.get("incident"))
            incident_id = str(scoring.get("incident_id") or "") if incident else ""
            # detect -> report. prevent -> block hanya untuk temuan kuat
            # (skor >= confidence_strong), bukan mode audit, dan tujuan diizinkan.
            strong = decision.get("strength") == "strong"
            action = "report"
            rule_name = "endpoint-detect"
            policy_extra = {}
            engine_decision = self._policy_decision(
                label=label, vector=activity, user=user, path=path,
                destination=destination, score=float(risk or 0),
                confidence=float(finding.get("confidence") or 0.0))
            if engine_decision is not None:
                if engine_decision.action == "block" and strong:
                    action = "block"
                rule_name = "policy:%s" % (engine_decision.policy_id or "engine")
                if engine_decision.action == "block" and not strong:
                    rule_name += ":not-strong"
                policy_extra = {
                    "policy_id": engine_decision.policy_id,
                    "policy_version": engine_decision.policy_version,
                    "exception_id": engine_decision.exception_id,
                    "cumulative_hits": engine_decision.cumulative_hits,
                    "policy_reason": engine_decision.reason,
                }
            elif mode == "prevent" and (audit or not strong):
                rule_name = "endpoint-detect:%s" % ("audit" if audit else "not-strong")
            elif activity == "chatapp":
                # CAKRA-67: aplikasi chat mengikuti chat_apps.action, bukan daftar lama.
                rule_name = "endpoint-chatapp:%s" % cand.get("chat_source", "")
                if mode == "prevent" and self.chat_action() == "block":
                    if cand.get("chat_source") == "open":
                        # file asli pengguna: unggahan tidak bisa ditarik, hanya peringatan
                        rule_name += ":cannot-block"
                    else:
                        action = "block"
            elif mode == "prevent":
                # CAKRA-81: clipboard and print follow the panel list: only when the
                # destination is in "Blokir" are they prevented (opt-in by policy).
                if not self.endpoint.is_allowed(label, channel) and (
                        dest_ok or activity not in ("clipboard", "print")):
                    action = "block"
                    rule_name = "endpoint-policy:%s" % channel
                elif dest_ok and activity in ("removable", "clipboard", "print"):
                    action = "block"
                    rule_name = "endpoint-prevent:%s" % activity
                elif (risk is not None and self.scoring
                      and risk >= int(self.scoring.thresholds.get("block", 75))
                      and activity in ("removable", "clipboard", "print", "cloud", "network")):
                    action = "block"
                    rule_name = "endpoint-score:%s" % activity
            if activity == "chatapp" and cand.get("chat_source") == "open" and action == "block":
                # CAKRA-67: also for a policy-engine block: the user's own file is never
                # touched and the upload cannot be pulled back, so it is reported.
                action = "report"
                rule_name += ":cannot-block"
            # CAKRA-81: "Enkripsi" dari kebijakan panel. Sama seperti blokir: hanya
            # mode prevent, bukan mode audit, temuan kuat, dan PC dengan -EnablePrevent.
            size_now = self._safe_size(path)
            encrypt_extra = {}
            # The admin chose "Enkripsi" for this destination, so it wins over the old
            # label rule (quarantine); a signed policy-engine block still wins.
            if (not (engine_decision is not None and action == "block")
                    and self._wants_encrypt(cand, label, mode, audit, strong)):
                if not apply_prevent:
                    rule_name = "endpoint-encrypt:%s:not-enabled" % activity
                else:
                    res = self._encrypt_policy(cand, finding["validators"])
                    if res["ok"]:
                        action = "encrypt"
                        rule_name = "endpoint-encrypt:%s" % activity
                        encrypt_extra = {"encrypted_as": os.path.basename(res["dest"]),
                                         "encrypt_kid": res["kid"]}
                    rule_name += " | %s" % res["detail"]
            # Blokir nyata selalu menjadi insiden (incident_on_block).
            if (action in ("block", "encrypt") and scoring and self.scoring
                    and self.scoring.cfg.get("incident_on_block", True)):
                self.scoring.mark_incident(scoring)
                incident = True
                incident_id = str(scoring.get("incident_id") or "")
            if apply_prevent and action == "block":
                detail = self._apply_local_prevent(cand, label, finding["validators"])
                rule_name += " | %s" % detail
            elif (apply_prevent and activity == "chatapp" and rule_name.endswith(":cannot-block")):
                user_notice.notify("chatapp_open", name=os.path.basename(path),
                                   what=_what(finding["validators"]),
                                   dest=cand.get("chat_app") or "", key="chatapp-open:%s" % path)
            flow = self._flow_fields(cand)
            # catat lokal (fitur yang sudah ada)
            write_log(self.conn, user, path, label, finding["validators"], channel,
                      action, detail=rule_name + self._flow_note(flow),
                      risk_score=risk, incident=incident, incident_id=incident_id,
                      content_hash=content, hash_chain=self.activity_hash_chain)
            # bentuk event untuk server. Tujuan yang tidak ada di daftar prevent
            # maupun report kebijakan panel hanya dicatat lokal (CAKRA-35).
            listed = server_prevent is None or server_report is None or \
                activity in set(server_prevent) | set(server_report) or action == "encrypt"
            if activity == "chatapp":   # CAKRA-67: "local" = hanya dicatat di PC
                listed = self.chat_action() in ("block", "report")
            if ship and self.shipper and listed:
                ev = self.shipper.build_event(
                    finding, policy=cand["policy"], dest_type=activity,
                    destination=cand["destination"], path=path,
                    bytes_=size_now, action=action, flow=flow,
                    scoring=scoring, user=user,
                    extra=dict(policy_extra, **encrypt_extra) or None)
                ev.update({
                    "event_id": dlp_detect.event_id(self.agent_host(), content, activity,
                                                    destination, bucket),
                    "content_sha256": content,
                    "activity": activity,
                    "score": float(decision.get("score") or 0.0),
                    "strength": decision.get("strength") or "normal",
                    "reason_codes": list(decision["reason_codes"]),
                    "checks": dict(decision["checks"]),
                    "pipeline_version": dlp_detect.PIPELINE_VERSION,
                    "audit": audit,
                })
                batch.append(ev)
            if incident and (not incident_id or incident_id not in incident_ids):
                summary["incidents"] += 1
                if incident_id:
                    incident_ids.add(incident_id)

        # Exfil storyline: korelasi hasil scan ini dengan visibility.db.
        if self.chain:
            try:
                chains = self.chain.detect(user=session_user)
            except Exception as e:
                print(f"  [chain] error: {e}")
                chains = []
                summary["telemetry_gaps"] += 1
            summary["chain_status"] = dict(getattr(self.chain, "last_status", {}) or {})
            if summary["chain_status"].get("degraded"):
                summary["telemetry_gaps"] += 1
                status_detail = json.dumps({
                    "visibility": summary["chain_status"].get("visibility"),
                    "activity": summary["chain_status"].get("activity"),
                    "visibility_db": summary["chain_status"].get("visibility_db"),
                }, sort_keys=True)
                print("  [chain] degraded: visibility=%s activity=%s" % (
                    summary["chain_status"].get("visibility"),
                    summary["chain_status"].get("activity")))
                gap_key = self._dedup_key("chain-gap", "visibility",
                                          ["chain_degraded"], status_detail)
                if not self._is_dup(gap_key):
                    write_log(self.conn, user, "chain://visibility", "Internal", [],
                              "visibility", "telemetry_gap", detail=status_detail,
                              risk_score=0, incident=False,
                              hash_chain=self.activity_hash_chain)
                    self._mark_dup(gap_key)
            for chain in chains:
                summary["chains"] += 1
                cid = str(chain.get("incident_id") or "")
                if not cid or cid not in incident_ids:
                    summary["incidents"] += 1
                    if cid:
                        incident_ids.add(cid)
                if ship and self.shipper:
                    ev = self.shipper.build_event(
                        chain["finding"], policy="endpoint-chain",
                        dest_type="chain", destination=chain["destination"],
                        path=chain["path"], bytes_=self._safe_size(chain["path"]),
                        action="report", scoring=chain["scoring"],
                        user=chain.get("user") or user,
                        extra={"chain_id": chain["chain_id"],
                               "parent_incident_id": chain.get("parent_incident_id"),
                               "chain_stages": [s.get("stage") for s in
                                                chain.get("stages") or []],
                               "chain_stage_count": len(chain.get("stages") or []),
                               "severity": "high"})
                    batch.append(ev)

        # decision_stats (jumlah per reason code) ikut ingest berikutnya; yang
        # mengirim adalah shipper. Tanpa set_decision_stats: tetap dikumpulkan.
        handed = False
        interval = float(self.config.get("decision_stats_interval", 300))
        if ship and self.shipper and (batch or now - self.decisions.window_start >= interval):
            stats = self.decisions.take_stats()
            setter = getattr(self.shipper, "set_decision_stats", None)
            if stats and callable(setter):
                setter(stats)
                handed = True
            elif stats:
                self.decisions.put_back(stats)

        self.origins.save()
        # kirim batch ke server (enqueue + flush; tahan panel down)
        if ship and self.shipper and (batch or handed):
            for ev in batch:
                self.shipper.enqueue(ev)
            ok = self.shipper.flush()
            summary["shipped"] = len(batch) if ok else 0
            summary["queued_pending"] = self.shipper.queue_size()
        return summary

    def _throttle_tick(self):
        """CAKRA-39: CPU limit between files; never stops the scan."""
        try:
            self.throttle.set_limit(self.config.get("cpu_max_percent", 25))
            self.throttle.tick()
        except Exception:
            pass

    def _canary_finding(self, entry, path, content_hash=""):
        finding = self.canary.finding(entry, path)
        finding["confidence"] = 1.0
        finding["decision"] = {
            "passed": True, "score": 1.0, "strength": "strong",
            "data_class": "CANARY", "validators": ["canary"], "match_count": 1,
            "reason_codes": ["CANARY"], "primary": "CANARY", "checks": {},
            "evidence": finding.get("evidence", ""),
        }
        finding["canary_entry"] = entry
        finding["content_sha256"] = content_hash
        return finding

    def _inspect(self, cand):
        """Pipeline CAKRA-39 untuk satu kandidat -> finding (dict untuk
        build_event) dengan keputusan di finding["decision"]. Hasil file
        disimpan per (path, ukuran, mtime) sehingga file yang tidak berubah
        tidak dibaca ulang. Canary diperiksa sebelum pipeline normal."""
        path = cand["path"]
        if cand.get("text") is not None:
            text = cand["text"]
            content_hash = dlp_detect.content_sha256(text or "")
            if self.canary:
                entry = self.canary.match(path, text, content_hash)
                if entry:
                    return self._canary_finding(entry, path, content_hash)
            decision = self.detector.inspect(text) if text else None
            return dlp_detect.as_finding(decision, source=path) if decision else None
        try:
            st = os.stat(path)
            stamp = (os.path.normcase(os.path.abspath(path)), st.st_size, int(st.st_mtime_ns))
        except OSError:
            stamp = None
        # Canary by path/token first; hash only when the registry asks for it.
        if self.canary:
            entry = self.canary.match(path, "", "")
            if entry:
                return self._canary_finding(entry, path)
            if bool(self.canary.section.get("hash_scan", False)):
                content_hash = self._sha256_file(path)
                entry = self.canary.match(path, "", content_hash)
                if entry:
                    return self._canary_finding(entry, path, content_hash)
        if stamp and stamp in self._inspected:
            return self._inspected[stamp]
        # CAKRA-39: per-file timeout, fail-open. A slow or broken reader gives a reason
        # code (FILE_TIMEOUT via ScanTimeout.reason), never a block.
        text, code = scan_limits.run_with_timeout(
            self._extract, float(self.config.get("per_file_timeout_seconds", 10) or 0), path)
        if code:
            decision = {"passed": False, "score": None, "reason_codes": [code],
                        "primary": code, "checks": {}, "evidence": ""}
        else:
            decision = self.detector.inspect(text or "", name=path)
        if self.canary and not code:
            content_hash = dlp_detect.content_sha256(text or "")
            entry = self.canary.match(path, text or "", content_hash)
            if entry:
                return self._canary_finding(entry, path, content_hash)
        finding = dlp_detect.as_finding(decision, source=path)
        if stamp:
            if len(self._inspected) >= int(self.config.get("inspect_cache_max", 20000)):
                self._inspected.clear()
            self._inspected[stamp] = finding
        return finding

    def _legacy_dup(self, cand, finding):
        """Sudah dikirim agent sebelum 2.6 (state/dedup.json, dedup_hours)?
        Supaya upgrade tidak mengirim ulang semuanya sekali."""
        if not self._dedup:
            return False
        validators = finding["validators"]
        if cand.get("sha256") and self._is_dup(self._legacy_dedup_key(
                cand["dest_type"], cand["path"], validators, cand["sha256"])):
            return True
        bare = self._legacy_dedup_key(cand["dest_type"], cand["path"], validators)
        if self._is_dup(bare):
            # kunci 2.3 tanpa hash: sekali dianggap terkirim, lalu dibuang supaya
            # isi yang berubah nanti tetap dilaporkan
            self._dedup.pop(bare, None)
            self._save_dedup()
            return True
        return False

    @staticmethod
    def _mtime(path):
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return 0

    # ------------------------------------------------------------------
    # CAKRA-32: asal dan tujuan data
    # ------------------------------------------------------------------
    def _vector_roots(self, selected=None):
        """[(root, vector)] untuk vektor berbasis folder, root terpanjang dulu."""
        out = []
        for name in ("removable", "cloud", "network", "local"):
            if selected and name not in selected:
                continue
            scanner = (self.vectors or {}).get(name)
            if scanner is None:
                continue
            try:
                for root in scanner.roots():
                    out.append((root, name))
            except Exception:
                continue
        out.sort(key=lambda x: len(os.path.abspath(x[0])), reverse=True)
        return out

    def _candidates_for_paths(self, paths, selected=None):
        """Kandidat untuk file yang baru berubah (notifikasi file system)."""
        exts = {e.lower() for e in self.config.get("file_extensions_to_scan") or []}
        roots = self._vector_roots(selected)
        out, seen = [], set()
        for path in paths:
            full = os.path.abspath(path)
            if full in seen or not os.path.isfile(full):
                continue
            if exts and os.path.splitext(full)[1].lower() not in exts:
                continue
            for root, name in roots:
                if data_flow._under(full, root):
                    seen.add(full)
                    scanner = self.vectors[name]
                    out.append((name, {"path": full, "text": None, "dest_type": name,
                                       "destination": root, "policy": scanner.POLICY}))
                    break
        return out

    def _place_of(self, path):
        """Jenis tempat sebuah file (local/removable/cloud/network)."""
        for root, name in self._vector_roots():
            if data_flow._under(path, root):
                return name
        if re.match(r"^(\\\\|//)", str(path)):
            return "network"
        return "local"

    def _flow_fields(self, cand):
        """direction, origin_* dan dest_* untuk satu kandidat (CAKRA-32)."""
        dest = cand["dest_type"]
        path = cand["path"]
        out = {}
        sha = cand.get("sha256") or ""
        if sha:
            out["sha256"] = sha
        try:
            if dest in ("removable", "cloud", "network", "print"):
                out["direction"] = "out"
            if dest == "removable":
                out.update(data_flow.usb_details(cand["destination"]))
            elif dest == "cloud":
                out.update(data_flow.cloud_details(cand["destination"], path))
            elif dest == "network":
                out["dest_share"] = data_flow.share_of(path, cand["destination"])
            elif dest == "chatapp":   # CAKRA-67
                out["direction"] = "out"
                out["dest_provider"] = str(cand.get("chat_app") or "")[:64]
                if cand.get("text") is not None:
                    out["origin_type"] = "app"
                    out["origin_app"] = cand.get("owner_app") or ""
                elif cand.get("chat_source") != "cache":
                    out["origin_type"] = self._place_of(path)
                    out["origin_path"] = path
                return out
            elif dest == "clipboard":
                if cand.get("text") is not None:
                    out["origin_type"] = "app"
                    out["origin_app"] = cand.get("owner_app") or ""
                else:  # file disalin lewat Explorer
                    out["origin_type"] = self._place_of(path)
                    out["origin_path"] = path
                return out
            if dest in ("removable", "cloud", "network", "local") and sha:
                origin = self.origins.origin(sha, path, dest)
                if origin:
                    out["origin_type"] = origin["kind"]
                    out["origin_path"] = origin["path"]
                    if dest == "local":
                        out["direction"] = "in"
                    url = data_flow.zone_identifier(origin["path"]).get("url")
                    if url:
                        out["origin_url"] = url
            if dest == "local" and not out.get("origin_type"):
                zone = data_flow.zone_identifier(path)
                if zone.get("url") or zone.get("referrer"):
                    out["origin_type"] = "web"
                    out["origin_url"] = zone.get("url") or zone.get("referrer")
                    out["direction"] = "in"
        except Exception as e:  # detail asal/tujuan tidak boleh menggagalkan event
            print(f"  [flow] {path}: {e}")
        return out

    @staticmethod
    def _flow_note(flow):
        parts = []
        if flow.get("direction"):
            parts.append("arah=" + flow["direction"])
        if flow.get("origin_path") or flow.get("origin_url"):
            parts.append("asal=" + (flow.get("origin_path") or flow.get("origin_url")))
        name = flow.get("dest_device_name") or flow.get("dest_provider") or flow.get("dest_share")
        if name:
            parts.append("tujuan=" + name)
        return (" | " + ", ".join(parts)) if parts else ""

    def watch_roots(self):
        enabled = self.enabled_vectors()
        return [root for root, _name in self._vector_roots()
                if _name in ("removable", "cloud", "local") and _name in enabled
                and not self._allowed_path(root)]

    def _classify_text(self, path, validators):
        """Tentukan label DLP dari folder + jenis data yang lolos validator."""
        label = self.classifier.classify_by_folder(path)
        override = set(self.config["classification_rules"].get("content_overrides_to_rahasia", []))
        if override & set(validators):
            label = "Rahasia"
        return label, list(validators)

    # ------------------------------------------------------------------
    # Policy engine 2.5: signed rules consulted before legacy lists.
    # ------------------------------------------------------------------
    def _reload_policy_engine(self):
        """(Re)build the signed policy engine from config.

        Sources (first that yields rules wins):
          1. config["policy_engine"]["signed_payload"] — verified against
             config["policy_engine"]["pubkey"]; invalid signature -> rejected.
          2. config["policy_engine"]["policies"] — local rules, only when
             policy_engine.allow_unsigned_local is true.
        """
        if not HAS_POLICY_ENGINE:
            return
        pe_cfg = self.config.get("policy_engine") or {}
        if not pe_cfg.get("enabled", False):
            self.policy_engine = None
            return
        policies = None
        signed = pe_cfg.get("signed_payload")
        pubkey = pe_cfg.get("pubkey")
        if signed:
            if verify_policy_set(signed, pubkey):
                policies = list(signed.get("policies") or [])
                self._policy_engine_hash = policy_set_hash(policies)
            else:
                # CAKRA-71: not "fail closed": the engine is off and the legacy
                # (2.6.0) rules decide. Blocking instead is a product question.
                print("[policy] signed_payload signature INVALID — policy set "
                      "ditolak; keputusan memakai aturan lama")
                self.policy_engine = None
                return
        elif pe_cfg.get("policies") and pe_cfg.get("allow_unsigned_local"):
            policies = list(pe_cfg.get("policies") or [])
            self._policy_engine_hash = policy_set_hash(policies)
        else:
            self.policy_engine = None
            return
        if not policies:
            self.policy_engine = None
            return
        db_path = os.path.join(self.state_dir, "cumulative.db")
        try:
            self.policy_engine = SignedPolicyEngine(
                policies, db_path=db_path,
                default_action=str(pe_cfg.get("default_action", "report")),
                min_version=int(pe_cfg.get("min_version", 0) or 0))
        except Exception as exc:
            print("[policy] engine init gagal: %s" % exc)
            self.policy_engine = None

    def _policy_decision(self, *, label, vector, user, path, destination,
                         score, confidence):
        """Consult the signed policy engine. None = engine disabled/no rule,
        so the caller falls back to the 2.6.0 strength + legacy lists."""
        if self.policy_engine is None:
            return None
        try:
            d = self.policy_engine.evaluate({
                "label": label, "vector": vector, "user": user,
                "path": path, "destination": destination,
                "score": score, "confidence": confidence,
            })
        except Exception:
            return None
        if d.reason == "no_match":
            return None
        return d

    @staticmethod
    def _channel_for(dest_type):
        return {
            "removable": "usb", "clipboard": "clipboard", "print": "print",
            "cloud": "upload_web", "network": "email_eksternal", "local": "simpan_lokal",
            "chatapp": "chat_app",
        }.get(dest_type, "simpan_lokal")

    def _block(self, file_path, mode_override=None):
        return self.actions._block(file_path, mode_override=mode_override)

    # ------------------------------------------------------------------
    # CAKRA-81: enkripsi dari kebijakan panel + print guard
    # ------------------------------------------------------------------
    def _wants_encrypt(self, cand, label, mode, audit, strong):
        """True bila kebijakan panel meminta file ini dienkripsi: tujuan dan label
        ada di daftar Enkripsi, mode prevent (Blokir aktif), bukan mode audit, dan
        temuan kuat. Teks (clipboard/print) tidak pernah dienkripsi."""
        dests = self.config.get("encrypt_destinations") or []
        dest = cand.get("dest_type")
        if not dests or dest not in dests or dest not in agent_policy.ENCRYPTABLE:
            return False
        if mode != "prevent" or audit or not strong or cand.get("text") is not None:
            return False
        if label not in (self.config.get("encrypt_labels") or ["Rahasia"]):
            return False
        path = str(cand.get("path") or "")
        return bool(path) and not path.lower().endswith(".cakra") and os.path.isfile(path)

    def _encrypt_policy(self, cand, validators):
        """Ganti file dengan <nama>.cakra (kunci publik tenant dari panel).
        {"ok", "dest", "detail", "kid"}; tidak pernah memuat isi kunci."""
        key = self.config.get("encryption_key") or {}
        out = {"ok": False, "dest": "", "kid": str(key.get("kid") or "")}
        if not HAS_POLICY_ENCRYPT:
            out["detail"] = "enkripsi gagal: cryptography tidak terpasang"
            return out
        if not key:
            out["detail"] = "enkripsi gagal: kunci enkripsi dari panel belum diterima"
            return out
        path = cand["path"]
        max_bytes = float(self.config.get("max_file_mb", 8)) * 1024 * 1024
        try:
            res = cakra_encrypt.encrypt_file(path, key, host=self.agent_host(),
                                             max_bytes=max_bytes)
        except Exception as e:  # satu file gagal tidak menghentikan scan
            res = {"ok": False, "dest": "", "detail": "enkripsi gagal: %s" % type(e).__name__}
        out.update(res)
        if out["ok"]:
            self._inspected.pop(path, None)
            user_notice.notify("encrypt", name=os.path.basename(path), what=_what(validators),
                               dest=os.path.basename(out["dest"]), key="encrypt:%s" % path)
        return out

    def _print_release(self):
        """Job yang sedang ditahan dilanjutkan (agent berhenti / guard mati)."""
        for printer, job_id in list(self._print_paused):
            PrintScanner.resume(printer, job_id)
        self._print_paused.clear()
        self._print_seen.clear()

    def _print_guard_on(self, apply_prevent):
        """Job print ditahan dan diperiksa hanya bila cetak memang bisa dicegah:
        mode prevent, -EnablePrevent, bukan mode audit, saluran print aktif, dan
        print ada di daftar Blokir panel. Selain itu job print tidak disentuh."""
        if not (apply_prevent and HAS_VECTORS and self.vectors):
            return False
        if str(self.config.get("mode", "detect")).lower() != "prevent" or self.audit_mode():
            return False
        if "print" not in self.enabled_vectors():
            return False
        prevent = self.config.get("server_prevent_destinations")
        if prevent is not None and "print" not in prevent:
            return False
        scanner = self.vectors.get("print")
        return bool(scanner and scanner.available())

    def _print_tick(self, apply_prevent, now=None):
        """Dipanggil tiap detik dari daemon. Job baru langsung di-pause; setelah
        selesai di-spool (atau 15 detik) isinya diperiksa: sensitif -> dibatalkan
        (popup + event), selain itu dilanjutkan. Mengembalikan jumlah job yang
        diperiksa."""
        if not self._print_guard_on(apply_prevent):
            if self._print_paused or self._print_seen:
                self._print_release()
            return 0
        now = time.time() if now is None else now
        scanner = self.vectors["print"]
        jobs = scanner.jobs()
        current = {(j["printer"], j["job_id"]): j for j in jobs}
        for key in current:
            if key in self._print_seen:
                continue
            self._print_seen[key] = now
            if PrintScanner.pause(*key):
                self._print_paused[key] = now
        self._print_seen = {k: t for k, t in self._print_seen.items() if k in current}
        self._print_paused = {k: t for k, t in self._print_paused.items() if k in current}
        spooling = PrintScanner.JOB_STATUS_SPOOLING
        ready = [k for k, t in self._print_paused.items()
                 if not (current[k].get("status", 0) & spooling) or now - t >= 15]
        if not ready:
            return 0
        try:
            self.run_endpoint(ship=True, apply_prevent=apply_prevent, vectors=["print"])
        except Exception as e:
            print(f"[print-guard] scan error: {e}")
        for key in ready:
            if key not in self._print_cancelled:
                PrintScanner.resume(*key)
            self._print_paused.pop(key, None)
            self._print_cancelled.discard(key)
        if len(self._print_cancelled) > 256:
            self._print_cancelled.clear()
        return len(ready)

    def _apply_local_prevent(self, cand, label, validators=None):
        """
        Tindakan blokir nyata di endpoint (hanya dipanggil di mode prevent):
          - clipboard : kosongkan clipboard + popup (CAKRA-81)
          - print     : batalkan job print + popup (CAKRA-81; dulu suspend, yang
                        tidak pernah jalan karena konstantanya tidak ada)
          - removable : set USB write-protect via registry
        Mengembalikan string detail untuk log.
        """
        ec = self.config.get("endpoint_control", {})
        dest = cand["dest_type"]
        if dest == "chatapp":
            return self._prevent_chatapp(cand, label, validators, ec)
        if dest == "clipboard":
            if label not in ec.get("block_clipboard_for_labels", ["Rahasia"]):
                return "clipboard: label tidak masuk daftar blokir"
            scanner = (self.vectors or {}).get("clipboard")
            ok = scanner.clear() if scanner else False
            if ok:
                user_notice.notify("clipboard", what=_what(validators), key="clipboard")
            return "clipboard %s" % ("dikosongkan" if ok else "gagal dikosongkan")
        if dest == "print":
            if label not in ec.get("block_print_for_labels", ["Rahasia"]):
                return "print: label tidak masuk daftar blokir"
            ok = PrintScanner.cancel(cand.get("printer"), cand.get("job_id"))
            if ok:
                self._print_cancelled.add((cand.get("printer"), cand.get("job_id")))
                user_notice.notify("print", name=cand.get("document") or "",
                                   what=_what(validators),
                                   key="print:%s:%s" % (cand.get("printer"), cand.get("job_id")))
            return "print job %s %s" % (cand.get("job_id"),
                                        "dibatalkan" if ok else "gagal dibatalkan")
        if dest == "removable":
            if label not in ec.get("block_usb_for_labels", ["Rahasia", "Internal"]):
                return "usb: label tidak masuk daftar blokir"
            feats = self.config.get("features") or {}
            if feats.get("native_usb") == "on" and HAS_NATIVE_USB:
                dest_drive = str(cand.get("destination") or "")
                matched = None
                try:
                    for dev in enumerate_usb_devices():
                        for letter in dev.get("letters") or []:
                            if dest_drive.rstrip("\\").rstrip(":").upper() == \
                                    letter.rstrip(":").upper():
                                matched = dev
                                break
                        if matched is not None:
                            break
                except Exception:
                    matched = None
                if matched is not None:
                    res_native = apply_device_policy(matched, "read_only")
                    if res_native.get("status") == "ok":
                        return "usb per-device (%s %s): %s" % (
                            matched.get("vid"), matched.get("pid"),
                            res_native.get("detail"))
                    if res_native.get("status") != "not_supported":
                        return "usb per-device gagal (%s): %s" % (
                            matched.get("device_id"), res_native.get("detail"))
            res = UsbWriteProtect.set(True)
            return "usb write-protect (global): %s" % res["detail"]
        if dest in ("cloud", "upload_web", "network"):
            # Cloud/network sink: file yang sudah tersinkron tidak bisa ditarik
            # kembali, jadi hentikan di sumber dengan karantina lokal.
            return "%s: %s" % (dest, self._block(cand["path"]))
        return "%s: tidak ada aksi lokal" % dest

    def _prevent_chatapp(self, cand, label, validators, ec):
        """CAKRA-67: clipboard dikosongkan sebelum ditempel ke aplikasi chat;
        salinan di folder kiriman aplikasi dipindah ke karantina."""
        if label not in ec.get("block_chatapp_for_labels", ["Rahasia", "Internal"]):
            return "chatapp: label tidak masuk daftar blokir"
        app = cand.get("chat_app") or cand.get("destination") or "aplikasi chat"
        source = cand.get("chat_source")
        if source == "clipboard":
            scanner = (self.vectors or {}).get("clipboard")
            ok = scanner.clear() if scanner else False
            if ok:
                user_notice.notify("chatapp_clipboard", what=_what(validators), dest=app,
                                   key="chatapp-clip:%s" % app)
            return "chatapp %s: clipboard %s" % (app, "dikosongkan" if ok else
                                                 "gagal dikosongkan")
        if source == "cache":
            res = self._block(cand["path"])
            if "karantina" in res and "GAGAL" not in res:
                user_notice.notify("chatapp_file", name=os.path.basename(cand["path"]),
                                   what=_what(validators), dest=app,
                                   key="chatapp-file:%s" % cand["path"])
            return "chatapp %s: %s" % (app, res)
        return "chatapp %s: tidak ada aksi lokal" % app

    # ------------------------------------------------------------------
    # Sinkronisasi kebijakan dari server (mode, threshold, playbook)
    # ------------------------------------------------------------------
    def _note_panel(self, ok):
        """CAKRA-75: hasil config pull terakhir di state/panel_status.json (dibaca
        installer), dan satu baris di log saat hasilnya berubah."""
        kind, text = "ok", "Panel terhubung dan token DLP diterima."
        try:
            answer = getattr(self.shipper, "last_answer", None)
            if not ok:
                kind, text = "network", "Panel tidak bisa dihubungi."
                if answer:
                    res = panel_check.explain(self.shipper, *answer)
                    kind = "not_panel" if res.ok else res.kind
                    text = " ".join([res.message] + res.hints)
            path = os.path.join(self.state_dir, "panel_status.json")
            tmp = "%s.%d.tmp" % (path, os.getpid())
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"ok": bool(ok), "kind": kind, "message": text,
                           "time": int(time.time()), "pid": os.getpid()}, f)
            os.replace(tmp, path)
            if getattr(self, "_panel_noted", None) != (kind, text):
                self._panel_noted = (kind, text)
                log_path = os.path.join(self.state_dir, "logs", "dlp-startup.log")
                os.makedirs(os.path.dirname(log_path), exist_ok=True)
                with open(log_path, "a", encoding="utf-8") as f:
                    f.write("[%s] pid=%s config pull %s: %s\n" % (
                        datetime.now().isoformat(timespec="seconds"), os.getpid(),
                        "OK" if ok else "GAGAL", text))
        except Exception as e:  # catatan status tidak boleh menghentikan agent
            print("[panel] status tidak tersimpan: %s" % e)

    def apply_server_config(self):
        """
        Tarik config + playbook dari panel; terapkan yang berwenang dari server.

        - mode server (detect/prevent) menimpa mode lokal
        - confidence_min / confidence_block / risk_min / volume_hits disimpan
        - playbook hanya diterapkan bila tanda tangan RS256 valid
        Mengembalikan dict info atau None bila panel tak terjangkau.
        """
        if not self.shipper:
            return None
        info = self.shipper.fetch_playbooks(self._config_pull_headers())
        self._note_panel(bool(info))
        if not info:
            return None  # panel tidak terjangkau: kebijakan terakhir tetap berlaku
        scfg = info["config"]
        if scfg.get("mode") in ("detect", "prevent"):
            self.config["mode"] = scfg["mode"]
        self.config["server_policy"] = {
            k: scfg[k] for k in ("confidence_min", "confidence_block", "risk_min",
                                 "volume_hits") if k in scfg
        }
        self.config["server_prevent_destinations"] = list(scfg.get("prevent_destinations") or [])
        self.config["server_report_destinations"] = list(scfg.get("report_destinations") or [])
        self.apply_policy(scfg)
        if self.usb_policy is not None:
            changed = self.usb_policy.offer(scfg.get("policy_set"), scfg.get("tenant") or "")
            info["usb_state"] = self._apply_usb_policy_set(changed)
            info["policy_set_version"] = self.usb_policy.store.version
            info["policy_set_state"] = self.usb_policy.store.state
        if getattr(self, "malware", None) is not None:   # CAKRA-79: daftar hash bertanda tangan
            self.malware.offer(scfg, scfg.get("tenant") or "")
            info["malware_version"] = self.malware.store.version
            info["malware_state"] = self.malware.store.state
        if getattr(self, "updater", None) is not None:   # CAKRA-90: update agen otomatis
            self.updater.mark_healthy()     # tarik config sukses = agen versi ini sehat
            info["update_state"] = self.updater.on_config(scfg)
        if getattr(self, "uninstall", None) is not None:   # CAKRA-66: kode uninstall offline
            try:
                self.uninstall.offer(scfg, scfg.get("tenant") or "")
                self.uninstall.flush(self.shipper)
            except Exception as e:
                print("[uninstall] gagal: %s" % e)
        info["policy_version"] = self.policy_store.version
        info["policy_state"] = self.policy_store.state
        if info["verified"]:
            # CAKRA-71: tanda tangan playbook dicek dengan kunci yang datang di respons
            # yang sama; tanpa pin, panel palsu / MITM bisa menandatangani sendiri.
            # Kunci harus sama dengan kunci kebijakan yang dipercaya (satu kunci panel).
            trusted = self.policy_store.trusted_key()
            pub = scfg.get("playbook_pubkey") or {}
            fp = agent_policy.key_fingerprint(pub) if isinstance(pub, dict) else ""
            if trusted and fp != trusted:
                print("[playbook] DITOLAK: kunci playbook berbeda dari kunci panel yang di-pin")
                info["verified"] = False
                info["playbooks"] = []
        if info["verified"]:
            self.playbooks = info["playbooks"]
            path = os.path.join(self.state_dir, "playbooks.json")
            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"version": scfg.get("playbook_version"),
                               "playbooks": info["playbooks"]}, f)
            except Exception:
                pass
        return info

    def apply_policy(self, scfg):
        """CAKRA-35: terapkan kebijakan bertanda tangan dari panel tanpa
        reinstall. Ditolak (tanpa tanda tangan, versi lama, isi salah) ->
        kebijakan terakhir yang valid tetap dipakai. True bila berubah."""
        if not self.policy_store.offer(scfg):
            if self.policy_store.policy:
                # daftar tujuan di config pull mengikuti versi terbaru panel;
                # yang berlaku tetap versi yang sudah diterapkan
                pol = self.policy_store.policy
                self.config["server_prevent_destinations"] = list(pol["prevent_destinations"])
                self.config["server_report_destinations"] = list(pol["report_destinations"])
            return False
        before = {k: self.config.get(k) for k in agent_policy.MANAGED_KEYS}
        self.config = agent_policy.apply_to_config(self.config, self.local_config,
                                                   self.policy_store.policy,
                                                   self.policy_store.encryption)
        rebuild = any(before.get(k) != self.config.get(k) for k in (
            "watch_paths", "cloud_paths", "network_paths", "file_extensions_to_scan",
            "chat_apps"))
        self._build_detector()   # ambang, pengecualian, jendela dedup (CAKRA-39)
        if HAS_POLICY_ENGINE:
            self._reload_policy_engine()
        if rebuild:
            self._build_vectors()
            self._sync_watcher()
        return True

    # ------------------------------------------------------------------
    # Loop daemon untuk Windows service: scan vektor + flush + refresh config
    # ------------------------------------------------------------------
    def run_daemon(self, interval=60, config_refresh=300, stop_event=None,
                   apply_prevent=False, vectors=None):
        """
        Loop utama agent sebagai service/background:
          - tarik config server tiap `config_refresh` detik
          - pindai semua vektor tiap `interval` detik
          - flush antrean offline bila panel kembali
          - berhenti saat stop_event ter-set (dipakai service Windows)
        apply_prevent=True mengaktifkan aksi blokir lokal bila mode server=prevent.
        """
        refresh = 0.0
        scan_limits.lower_priority()  # CAKRA-39: below normal on Windows (psutil)
        self._start_updater()         # CAKRA-90
        if HAS_VECTORS and self.vectors and self.config.get("realtime_watch", True) \
                and data_flow.HAS_WATCHDOG and self.watcher is None:
            self.watcher = data_flow.FlowWatcher(self.config.get("file_extensions_to_scan"))
        settle = float(self.config.get("watch_settle_seconds", 1.5))
        if self.malware is not None:   # CAKRA-79: USB yang sudah tercolok ikut dipindai
            self.malware.start()
            self._malware_tick()
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            now = time.time()
            if self.shipper and (now - refresh) >= config_refresh:
                try:
                    self.apply_server_config()
                except Exception as e:
                    print(f"[daemon] config refresh gagal: {e}")
                refresh = now
            try:
                summary = self.run_endpoint(ship=True, apply_prevent=apply_prevent, vectors=vectors)
                print(f"[daemon] scan: {summary['scanned']} terpindai, "
                      f"{summary['hits']} hit, {summary.get('shipped', 0)} terkirim"
                      + (f", antre {summary.get('queued_pending', 0)}"
                         if summary.get('queued_pending') else ""))
            except Exception as e:
                print(f"[daemon] endpoint scan error: {e}")
            if self.shipper:
                try:
                    self.shipper.flush()
                except Exception:
                    pass
            # tunggu interval, tapi bangun cepat bila stop diminta. Dengan
            # watcher, file yang berubah (mis. disalin ke USB) dipindai dalam
            # beberapa detik; scan interval tetap jadi jaring pengaman.
            self._sync_watcher()
            # interval scan dari kebijakan panel bila ada (CAKRA-35)
            deadline = time.time() + int(self.config.get("policy_scan_interval") or interval)
            resync = time.time() + 10
            while time.time() < deadline:
                if stop_event is not None and stop_event.is_set():
                    self._print_release()
                    self._stop_watcher()
                    return
                try:  # CAKRA-81: job print baru ditahan dan diperiksa dalam ~1 detik
                    self._print_tick(apply_prevent)
                except Exception as e:
                    print(f"[print-guard] error: {e}")
                if self.watcher is None:
                    time.sleep(1)
                    if time.time() >= resync:  # CAKRA-63: USB baru dicolok
                        self._usb_policy_tick()
                        self._malware_tick()
                        resync = time.time() + 10
                    continue
                if self.watcher.wake.wait(1):
                    changed = self.watcher.drain(settle)
                    if changed:
                        try:
                            s = self.run_endpoint(ship=True, apply_prevent=apply_prevent,
                                                  paths=changed)
                            if s["hits"]:
                                print(f"[watch] {len(changed)} file berubah, {s['hits']} hit, "
                                      f"{s.get('shipped', 0)} terkirim")
                        except Exception as e:
                            print(f"[watch] scan error: {e}")
                    else:
                        time.sleep(0.5)
                if time.time() >= resync:  # USB dicolok/dicabut
                    self._sync_watcher()
                    self._usb_policy_tick()
                    self._malware_tick()
                    resync = time.time() + 10
        self._stop_watcher()

    def run_malware_scan(self, folder, ship=True):
        """CAKRA-79 --malware-scan: satu kali pindai folder/drive, cetak hasilnya."""
        if self.malware is None:
            print("[malware] modul malware tidak aktif")
            return None
        if ship and self.shipper:
            try:
                self.apply_server_config()
            except Exception as e:
                print(f"[malware] config panel tidak bisa ditarik: {e}")
        if not ship:
            self.malware.shipper = None
        self.malware.scan_now(folder)
        st = self.malware.stats
        print("\n=== MALWARE SCAN ===")
        print(f"  file dipindai : {st['files']}")
        print(f"  berbahaya     : {st['malicious']} (dikarantina {st['quarantined']})")
        print(f"  mencurigakan  : {st['suspicious']}")
        print(f"  {self.malware.defender.name:<14}: {self.malware.defender.available() or 'aktif'}")
        for name, why in self.malware.capabilities().items():   # CAKRA-83
            print(f"  {name:<14}: {why or 'aktif'}")
        return st

    def _usb_policy_tick(self):
        """CAKRA-63: USB yang baru dicolok ikut dikunci; registry yang dihapus
        orang lain dipasang lagi selama panel memblokir."""
        if self.usb_policy is None:
            return
        if self.usb_policy.decision() == "block_write":
            try:
                self._apply_usb_policy_set()
            except Exception as e:
                print(f"[usb-policy] tick gagal: {e}")
        self._usb_block_tick()

    def _usb_block_tick(self):
        """CAKRA-78: USB dicolok saat diblokir panel, dan tulis ke USB yang
        ditolak Windows, menjadi event DLP (action=block). Tidak pernah raise."""
        if self.usb_block is None or self.usb_policy is None:
            return 0
        try:
            blocked = (self.usb_policy.decision() == "block_write"
                       and self.usb_policy.enforcer.state == "blocked")
            recs = self.usb_block.tick(blocked, self.usb_policy.decision_policy_id(),
                                       user_fn=_local_user)
            for rec in recs:
                target = rec.get("path") or rec.get("destination") or ""
                name = rec.get("dest_device_name") or ""
                write_log(self.conn, rec.get("user") or "", target, "USB", [],
                          "removable", "block",
                          detail="%s | %s%s" % (rec.get("policy"), rec.get("kind"),
                                                " | " + name if name else ""),
                          risk_score=None, hash_chain=self.activity_hash_chain)
                print("[usb-block] %s %s %s" % (rec.get("kind"), target, name))
            if recs and self.shipper:
                for rec in recs:
                    self.shipper.enqueue(usb_block_events.to_event(
                        self.shipper, rec, self.agent_host()))
                self.shipper.flush()
            return len(recs)
        except Exception as e:
            print(f"[usb-block] tick gagal: {e}")
            return 0

    def _sync_watcher(self):
        if self.watcher is None:
            return
        try:
            self.watcher.sync(self.watch_roots())
        except Exception as e:
            print(f"[watch] gagal memantau folder: {e}")

    def _stop_watcher(self):
        if self.watcher is not None:
            self.watcher.stop()

    @staticmethod
    def _sha256_file(path):
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError:
            return ""

    @staticmethod
    def _safe_size(path):
        try:
            return os.path.getsize(path)
        except Exception:
            return 0

    def close(self):
        self.conn.close()


# ==============================================================================
# ENTRY POINT / CLI
# ==============================================================================



def _crash_log_candidates(config_path):
    """Lokasi log startup yang bisa ditulis walau config ada di Program Files."""
    # CAKRA-71: no CAKRA_DLP_LOG override. The elevated task inherits the user's
    # environment, so it let a user choose where an admin process creates folders
    # and appends text.
    candidates = []
    try:
        with open(config_path, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        state_dir = cfg.get("agent_state_dir")
        if state_dir:
            if not os.path.isabs(state_dir):
                state_dir = os.path.join(os.path.dirname(os.path.abspath(config_path)),
                                         state_dir)
            candidates.append(os.path.join(state_dir, "logs", "dlp-startup.log"))
    except Exception:
        pass
    try:
        base = os.path.dirname(os.path.abspath(config_path))
        candidates.extend([
            os.path.join(base, "logs", "dlp-startup.log"),
            os.path.join(base, "dlp-startup.log"),
        ])
    except Exception:
        pass
    local = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_STATE_HOME")
    if local:
        candidates.append(os.path.join(local, "CakraDlp", "logs", "dlp-startup.log"))
    candidates.append(os.path.join(tempfile.gettempdir(), "cakra-dlp-startup.log"))
    return candidates


def _log_start(config_path):
    """Tulis penanda start agar task yang langsung mati tetap bisa dilacak."""
    line = "[%s] start pid=%s argv=%s\n" % (
        datetime.now().isoformat(timespec="seconds"), os.getpid(),
        " ".join(sys.argv))
    for path in _crash_log_candidates(config_path):
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)
            return path
        except Exception:
            continue
    return ""


def _log_crash(config_path, exc=None):
    """Tulis traceback startup ke file; stdout task tidak selalu tertangkap."""
    detail = traceback.format_exc() if exc is None else (
        "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    )
    header = (
        "\n[%s] pid=%s argv=%s\n%s\n"
        % (datetime.now().isoformat(timespec="seconds"), os.getpid(),
           " ".join(sys.argv), detail)
    )
    for path in _crash_log_candidates(config_path):
        try:
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(header)
            return path
        except Exception:
            continue
    return ""


def run_doctor(config_path="dlp_config.json"):
    """Preflight read-only untuk live test. Exit 0 = tidak ada FAIL."""
    import importlib.util

    results = []

    def add(level, name, detail=""):
        results.append((level, name, detail))

    add("PASS", "python", platform.python_version() + " / " + platform.system())
    try:
        cfg = load_config(config_path)
        add("PASS", "config", os.path.abspath(config_path))
    except Exception as exc:
        add("FAIL", "config", "%s: %s" % (config_path, exc))
        cfg = None

    required_mods = [("cryptography", "enkripsi/queue"), ("websocket", "remote")]
    optional_mods = [
        ("win32clipboard", "clipboard Windows"),
        ("win32serviceutil", "Windows service"),
        ("win32print", "print suspend"),
        ("docx", "pembaca .docx"),
        ("pdfplumber", "pembaca .pdf"),
        ("openpyxl", "pembaca .xlsx"),
        ("pptx", "pembaca .pptx"),
        ("xlrd", "pembaca .xls"),
        ("watchdog", "visibility realtime"),
        ("mss", "remote screenshot"),
        ("PIL", "remote JPEG"),
        ("psutil", "remote proses"),
        ("pyperclip", "clipboard fallback"),
    ]
    linux = sys.platform.startswith("linux")
    mac = sys.platform == "darwin"
    if linux or mac:
        # CAKRA-65: remote assist dan modul win32 tidak dipakai di Linux
        required_mods = [m for m in required_mods if m[0] != "websocket"]
        optional_mods = [m for m in optional_mods if not m[0].startswith("win32")]
    for mod, label in required_mods:
        if importlib.util.find_spec(mod):
            add("PASS", "dep:" + mod, label)
        else:
            add("FAIL", "dep:" + mod, label + " wajib")
    if linux:
        try:
            import shutil
            import cakra_platform
            add("PASS", "os", cakra_platform.os_label())
            add("PASS" if cakra_platform.is_root() else "WARN", "root",
                "ya" if cakra_platform.is_root() else
                "tidak: blokir USB dan scan folder pengguna lain tidak jalan")
            disks = cakra_platform.usb_disks()
            add("PASS", "usb", "%d USB storage, %d mount" % (
                len(disks), len(cakra_platform.removable_mounts(disks=disks))))
            add("PASS" if shutil.which("blockdev") or os.path.exists("/usr/sbin/blockdev")
                else "WARN", "blockdev", "untuk blokir tulis USB")
            add("PASS", "usb-block", "aturan udev %s" % (
                "terpasang" if cakra_platform.udev_rule_installed() else "tidak ada"))
            av = shutil.which("clamdscan") or shutil.which("clamscan")
            add("PASS" if av else "WARN", "clamav",
                av or "tidak terpasang: scan malware hanya hash/script/arsip/PE")
        except Exception as exc:
            add("WARN", "linux", str(exc))
    if mac:
        # CAKRA-86: macOS (LaunchDaemon root)
        try:
            import shutil
            import cakra_platform
            add("PASS", "os", cakra_platform.os_label())
            add("PASS" if cakra_platform.is_root() else "WARN", "root",
                "ya" if cakra_platform.is_root() else
                "tidak: blokir USB dan scan folder pengguna lain tidak jalan")
            vols = cakra_platform.mac_removable_volumes()
            add("PASS", "usb", "%d volume USB/eksternal (%s), disk boot dikecualikan: %s" % (
                len(vols), ", ".join("%s %s%s" % (v["volume"], v["mount"], " ro" if v["ro"] else "")
                                     for v in vols) or "-",
                ",".join(sorted(cakra_platform.mac_boot_disks())) or "?"))
            add("PASS" if os.path.exists(cakra_platform.MAC_DISKUTIL) else "WARN", "diskutil",
                "untuk deteksi dan blokir tulis USB")
            add("WARN", "usb-block",
                "macOS tanpa MDM/Endpoint Security: blokir = remount read-only + pengawas "
                "/Volumes (jeda sampai 2 detik setelah USB dicolok)")
            fda = mac_full_disk_access()
            add("PASS" if fda[0] else "WARN", "full-disk-access", fda[1])
            av = None
            for name in ("clamdscan", "clamscan"):
                av = av or shutil.which(name) or next(
                    (os.path.join(d, name) for d in ("/opt/homebrew/bin", "/usr/local/bin")
                     if os.path.exists(os.path.join(d, name))), None)
            add("PASS" if av else "WARN", "clamav",
                av or "tidak terpasang (brew install clamav): scan malware hanya "
                      "hash/YARA/script/arsip/PE")
        except Exception as exc:
            add("WARN", "macos", str(exc))
    for mod, label in optional_mods:
        if importlib.util.find_spec(mod):
            add("PASS", "dep:" + mod, label)
        else:
            level = "FAIL" if (platform.system() == "Windows"
                              and mod.startswith("win32")) else "WARN"
            add(level, "dep:" + mod, label + " tidak ada")
    # CAKRA-83: malware fase 2. yara-python opsional: tanpa itu aturan YARA mati,
    # detektor lain tetap jalan. AMSI hanya Windows (amsi.dll lewat ctypes).
    # CAKRA-93: YARA-X dipakai bila yara-python tidak ada (mis. Python 3.14).
    if importlib.util.find_spec("yara"):
        add("PASS", "malware:yara", "yara-python terpasang (aturan YARA aktif)")
    elif importlib.util.find_spec("yara_x"):
        add("PASS", "malware:yara", "yara-x terpasang (aturan YARA aktif lewat YARA-X)")
    else:
        add("WARN", "malware:yara",
            "yara-python / yara-x tidak terpasang: aturan YARA mati, detektor lain tetap jalan "
            "(pasang: python -m pip install yara-x)")
    add("PASS", "malware:macro", "pemeriksa makro Office bawaan (tanpa paket tambahan)")
    if platform.system() == "Windows":
        try:
            import ctypes
            ctypes.WinDLL("amsi.dll")
            add("PASS", "malware:amsi", "amsi.dll tersedia")
        except Exception as exc:
            add("WARN", "malware:amsi", "AMSI tidak bisa dipakai: %s" % exc)

    if cfg:
        actions = cfg.get("actions_config") or {}
        for key in ("log_db_path", "quarantine_dir", "encrypted_dir", "report_dir"):
            value = str(actions.get(key) or "")
            if value:
                add("PASS", "path:" + key, value)
            else:
                add("FAIL", "path:" + key, "kosong")
        panel = str(cfg.get("panel_url") or "")
        if panel:
            add("PASS", "panel_url", panel)
            if panel.startswith("http://"):
                add("WARN", "tls", "panel memakai HTTP polos")
            ca = str(cfg.get("tls_ca_file") or "")
            if ca and not os.path.isfile(ca):
                add("FAIL", "tls_ca_file", "tidak ditemukan: " + ca)
            pin = str(cfg.get("tls_pin_sha256") or "")
            if pin and not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
                add("FAIL", "tls_pin_sha256", "harus 64 hex")
        else:
            add("WARN", "panel_url", "kosong (mode standalone)")
        if not str(cfg.get("dlp_token") or ""):
            add("WARN", "dlp_token", "kosong; event tidak akan terkirim")
        try:
            for name, pattern in (cfg.get("content_patterns") or {}).items():
                if str(name).startswith("_"):
                    continue
                re.compile(pattern)
            add("PASS", "content_patterns", "%d pola" % sum(
                1 for n in (cfg.get("content_patterns") or {})
                if not str(n).startswith("_")))
        except re.error as exc:
            add("FAIL", "content_patterns", "regex invalid: %s" % exc)

        state = cfg.get("agent_state_dir") or "."
        try:
            os.makedirs(state, exist_ok=True)
            probe = os.path.join(state, ".doctor-probe")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.remove(probe)
            add("PASS", "state_dir", os.path.abspath(state))
        except Exception as exc:
            add("FAIL", "state_dir", "%s: %s" % (state, exc))

        db_path = (cfg.get("actions_config") or {}).get("log_db_path")
        if db_path:
            try:
                probe_db = os.path.join(state, ".doctor-probe.db")
                conn = init_db(probe_db)
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                if bool(cfg.get("activity_hash_chain", True)):
                    chain_ok, chain_detail = verify_activity_chain(conn)
                    if chain_ok and chain_detail.get("state") == "no_hashed_rows":
                        add("WARN", "activity_chain", "belum ada baris hash-chain")
                    elif chain_ok:
                        add("PASS", "activity_chain",
                            "%d hashed, %d legacy" % (chain_detail.get("checked", 0),
                                                      chain_detail.get("legacy", 0)))
                    else:
                        add("FAIL", "activity_chain", json.dumps(chain_detail, sort_keys=True))
                conn.close()
                for suffix in ("", "-wal", "-shm"):
                    try:
                        os.remove(probe_db + suffix)
                    except OSError:
                        pass
                add("PASS", "sqlite", "journal_mode=" + str(mode))
            except Exception as exc:
                add("FAIL", "sqlite", str(exc))

        base = os.path.dirname(os.path.abspath(config_path))
        state_cfg = cfg.get("agent_state_dir") or "state"
        if not os.path.isabs(state_cfg):
            state_cfg = os.path.join(base, state_cfg)
        state_cfg = os.path.abspath(state_cfg)

        canary_cfg = cfg.get("canary") or {}
        if canary_cfg and bool(canary_cfg.get("enabled", True)):
            try:
                from cakra_canary import CanaryRegistry
                health = CanaryRegistry(cfg, config_path).health()
                if health.get("state") == "ok":
                    add("PASS", "canary", "%d entri" % health.get("entries", 0))
                elif health.get("state") == "missing":
                    add("WARN", "canary", "registry belum ada; jalankan --canary-init")
                elif health.get("state") == "empty":
                    add("WARN", "canary", "registry kosong")
                else:
                    add("WARN", "canary", health.get("error") or health.get("state"))
            except Exception as exc:
                add("WARN", "canary", str(exc))

        chain_cfg = cfg.get("chain") or {}
        if chain_cfg and bool(chain_cfg.get("enabled", True)):
            vis = str(chain_cfg.get("visibility_db") or "visibility.db")
            if not os.path.isabs(vis):
                vis = os.path.join(state_cfg, vis)
            if not os.path.isfile(vis):
                add("WARN", "chain_visibility",
                    "tidak ada: %s (chain buta)" % vis)
            else:
                try:
                    uri = Path(vis).absolute().as_uri() + "?mode=ro"
                    vconn = sqlite3.connect(uri, uri=True, timeout=5)
                    try:
                        count = vconn.execute(
                            "SELECT COUNT(*) FROM visibility_events").fetchone()[0]
                    finally:
                        vconn.close()
                    add("PASS", "chain_visibility", "%d event" % int(count or 0))
                except Exception as exc:
                    add("WARN", "chain_visibility", str(exc))

    root = os.path.dirname(os.path.abspath(__file__))
    manifest = os.path.join(root, "integrity.json")
    if os.path.exists(manifest):
        try:
            from cakra_integrity import verify_manifest
            ok, issues = verify_manifest(root)
            if ok:
                add("PASS", "integrity", "baseline cocok")
            else:
                add("FAIL", "integrity", "%d file berubah/hilang" % len(issues))
        except Exception as exc:
            add("FAIL", "integrity", str(exc))
    else:
        add("WARN", "integrity", "integrity.json belum ada (sumber dev)")

    print("=== CAKRA DLP DOCTOR ===")
    for level, name, detail in results:
        print("%-4s %-24s %s" % (level, name, detail))
    failed = sum(1 for level, _, _ in results if level == "FAIL")
    warned = sum(1 for level, _, _ in results if level == "WARN")
    print("\nHasil: %d PASS, %d WARN, %d FAIL" % (
        len(results) - failed - warned, warned, failed))
    return 1 if failed else 0


def _integrity_gate(config_path):
    """Return 0/None bila lolos, 3 bila baseline ada tapi tidak cocok."""
    try:
        cfg = load_config(config_path)
    except Exception:
        return None
    if not bool(cfg.get("integrity_enforce", False)):
        return None
    root = os.path.dirname(os.path.abspath(__file__))
    manifest = os.path.join(root, "integrity.json")
    if not os.path.exists(manifest):
        return None  # sumber dev / instalasi lama tanpa baseline
    try:
        from cakra_integrity import verify_manifest
    except ImportError:
        print("[integrity] cakra_integrity tidak tersedia; start ditolak",
              file=sys.stderr)
        return 3
    ok, issues = verify_manifest(root)
    if ok:
        return None
    for issue in issues:
        print("[integrity] %s" % json.dumps(issue, sort_keys=True), file=sys.stderr)
    print("[integrity] baseline tidak cocok; jalankan installer ulang atau "
          "regenerasi integrity.json", file=sys.stderr)
    return 3



def _linux_desktop_headers(config):
    """CAKRA-87: X-Cakra-Desktop dari loop clipboard sesi pengguna Linux: jenis sesi
    dan fitur yang bisa jalan (panel menampilkan yang tidak didukung)."""
    try:
        import linux_desktop
        info = linux_desktop.session_info()
        caps = linux_desktop.capabilities(
            info, clip_kind=linux_desktop.clipboard_kind(),
            xwayland_watermark=bool(config.get("linux_watermark_xwayland", False)))
        return {"X-Cakra-Desktop": linux_desktop.desktop_header(caps)}
    except Exception as e:  # noqa: BLE001
        print(f"[desktop] status sesi tidak terbaca: {e}")
        return {}


def _chat_watch(agent, args, seconds, step=0.25, sleep=time.sleep, clock=time.time):
    """CAKRA-67: tunggu `seconds` sambil memantau aplikasi chat desktop."""
    end = clock() + seconds
    while True:
        scanner = (agent.vectors or {}).get("chatapp")
        if scanner is not None and "chatapp" in agent.enabled_vectors():
            try:
                if scanner.pending():
                    summary = agent.run_endpoint(ship=not args.no_ship, vectors=["chatapp"],
                                                 apply_prevent=args.prevent)
                    if summary.get("hits"):
                        print(f"  aplikasi chat: {summary['hits']} hit")
            except Exception as e:
                print(f"[chat-watch] error: {e}", file=sys.stderr)
        left = end - clock()
        if left <= 0:
            return
        sleep(min(step, left))


def main():
    # pythonw.exe tidak menyediakan stdout/stderr; print() tidak boleh membuat
    # watcher clipboard crash hanya karena tidak ada console.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    parser = argparse.ArgumentParser(description="DLP Agent Sederhana (Prototype)")
    parser.add_argument("--config", default="dlp_config.json", help="Path ke file konfigurasi JSON")
    parser.add_argument("--scan", action="store_true", help="Jalankan penemuan & klasifikasi data (fitur 1-2)")
    parser.add_argument("--simulate", action="store_true", help="Simulasikan event + kebijakan + tindakan (fitur 3-5)")
    parser.add_argument("--report", action="store_true", help="Cetak laporan & ekspor CSV (fitur 6)")
    parser.add_argument("--anomaly", action="store_true", help="Cek deteksi anomali (fitur 7)")
    parser.add_argument("--all", action="store_true", help="Jalankan semua tahap secara berurutan")
    parser.add_argument("--watch", action="store_true",
                         help="[BARU] Mode realtime: pantau scan_paths terus-menerus (Ctrl+C untuk berhenti)")
    parser.add_argument("--poll-interval", type=int, default=10,
                         help="[BARU] Interval detik untuk anomaly check/polling saat --watch (default: 10)")
    parser.add_argument("--endpoint", action="store_true",
                         help="[BARU] Pindai semua vektor endpoint (clipboard/USB/print/cloud/network/local), "
                              "deteksi data sensitif, lalu kirim event ke server Cakra (bila panel_url diisi).")
    parser.add_argument("--endpoint-vector", action="append", default=None,
                         help="Batasi ke vektor tertentu (boleh diulang). Default: semua vektor aktif.")
    parser.add_argument("--clipboard-watch", action="store_true",
                         help="[BARU] Loop cepat khusus clipboard; dipakai task clipboard agar copy "
                              "sensitif tertangkap sebelum clipboard berubah.")
    parser.add_argument("--endpoint-interval", type=int, default=2,
                         help="[BARU] Interval detik untuk --clipboard-watch (default: 2).")
    parser.add_argument("--no-ship", action="store_true",
                         help="Jangan kirim ke server; hanya deteksi + catat lokal (uji offline).")
    parser.add_argument("--prevent", action="store_true",
                         help="Terapkan tindakan blokir lokal sesuai endpoint_control (butuh mode prevent).")
    parser.add_argument("--daemon", action="store_true",
                         help="[BARU] Mode service: sync config server + scan vektor + flush antrean "
                              "secara periodik (dipakai oleh dlp_service_windows.py).")
    parser.add_argument("--interval", type=int, default=60,
                         help="[BARU] Interval detik antar scan vektor pada --daemon (default: 60).")
    parser.add_argument("--config-refresh", type=int, default=300,
                         help="[BARU] Interval detik tarik config/playbook dari server (default: 300).")
    parser.add_argument("--enforce-usb-block", action="store_true",
                         help="[BARU] Terapkan blokir USB NYATA di OS saat ini (butuh admin/root)")
    parser.add_argument("--enforce-usb-unblock", action="store_true",
                         help="[BARU] Kembalikan akses USB ke normal di OS saat ini (butuh admin/root)")
    parser.add_argument("--verify-integrity", action="store_true",
                         help="Bandingkan file agent dengan baseline integrity.json "
                              "(exit 3 bila ada file berubah/hilang).")
    parser.add_argument("--doctor", action="store_true",
                         help="Preflight live test: cek dependency, config, DB, "
                              "path, dan baseline integritas tanpa mengirim event.")
    parser.add_argument("--check-panel", action="store_true",
                         help="Cek koneksi ke panel (alamat, TLS/pin, token, kunci "
                              "kebijakan) memakai --config. Exit 0 = terhubung.")
    parser.add_argument("--version", action="store_true",
                         help="Cetak versi agent dari config.")
    parser.add_argument("--malware-scan", default="", metavar="FOLDER",
                         help="CAKRA-79: pindai satu folder / drive USB dengan detektor "
                              "malware sekarang (karantina + kirim alert seperti daemon).")
    parser.add_argument("--canary-init", action="store_true",
                         help="Buat file canary sintetis + registry untuk uji exfil.")
    parser.add_argument("--canary-dir", default="",
                         help="Folder canary (default: config canary.directory).")
    parser.add_argument("--canary-count", type=int, default=3,
                         help="Jumlah file canary yang dibuat (default: 3).")
    args = parser.parse_args()

    if args.verify_integrity:
        try:
            from cakra_integrity import verify_manifest
        except ImportError:
            print("[integrity] modul cakra_integrity tidak tersedia", file=sys.stderr)
            return 2
        root = os.path.dirname(os.path.abspath(__file__))
        ok, issues = verify_manifest(root)
        if ok:
            print("[integrity] OK: %s" % root)
            return 0
        for issue in issues:
            print("[integrity] %s" % json.dumps(issue, sort_keys=True),
                  file=sys.stderr)
        return 3

    # Doctor/version tetap jalan walau baseline tidak cocok, supaya operator
    # bisa mendiagnosis sebelum reinstalasi.
    if args.doctor:
        return run_doctor(args.config)
    if args.check_panel:
        try:
            cfg = load_config(args.config)
        except Exception as exc:
            print("[GAGAL] config tidak terbaca: %s" % exc)
            return panel_check.CODES["config"]
        return panel_check.report(panel_check.check(cfg))
    if args.version:
        try:
            cfg = load_config(args.config)
            print("Cakra DLP Agent %s (%s)" % (
                cfg.get("agent_version", "?"), cfg.get("agent_tag", "?")))
            return 0
        except Exception as exc:
            print("[version] config tidak terbaca: %s" % exc, file=sys.stderr)
            return 2

    # Integrity enforcement: baseline dibuat installer. Bila manifest ada
    # dan ada file agent yang berubah/hilang, agent menolak start (fail closed).
    gate = _integrity_gate(args.config)
    if gate:
        return gate

    if args.canary_init:
        if not HAS_CANARY:
            print("[canary] modul cakra_canary tidak tersedia", file=sys.stderr)
            return 2
        try:
            result = generate_canaries(args.config, args.canary_dir,
                                        args.canary_count)
        except Exception as exc:
            print("[canary] gagal membuat file: %s" % exc, file=sys.stderr)
            return 2
        print("[canary] registry: %s" % result["registry"])
        print("[canary] folder  : %s" % result["directory"])
        for entry in result["created"]:
            print("  %s  %s" % (entry["token"], entry["path"]))
        return 0

    _log_start(args.config)

    try:
        agent = DLPAgent(config_path=args.config)
    except Exception as exc:
        log_path = _log_crash(args.config, exc)
        print(f"[startup] agent gagal start: {exc}", file=sys.stderr)
        if log_path:
            print(f"[startup] traceback: {log_path}", file=sys.stderr)
        return 1
    scanned_files = []

    try:
        if args.scan or args.all:
            scanned_files = agent.run_discovery_scan()

        if args.simulate or args.all:
            if not scanned_files:
                scanned_files = agent.run_discovery_scan()
            agent.run_event_simulation(scanned_files)

        if args.report or args.all:
            agent.run_report()

        if args.anomaly or args.all:
            agent.run_anomaly_check()

        if args.malware_scan:
            agent.run_malware_scan(args.malware_scan, ship=not args.no_ship)

        if args.enforce_usb_block:
            agent.run_usb_enforcement(block=True)

        if args.enforce_usb_unblock:
            agent.run_usb_enforcement(block=False)

        if args.watch:
            agent.run_watch(poll_interval_seconds=args.poll_interval)
            return  # --watch itu loop tanpa henti, jangan sampai lanjut ke finally lalu keluar ganda

        if args.clipboard_watch:
            print("=== CLIPBOARD WATCH ===")
            print(f"  interval: {max(1, args.endpoint_interval)}s")
            # CAKRA-81: hanya clipboard yang berubah yang diperiksa, dan kebijakan
            # panel (mode, daftar Blokir) ditarik ulang tiap config_refresh detik;
            # dulu loop ini tidak pernah tahu mode prevent dari panel.
            agent.config["clipboard_only_changes"] = True
            agent.local_config["clipboard_only_changes"] = True
            agent.desktop_session = True     # CAKRA-87: lapor sesi desktop Linux
            agent._build_vectors()
            refreshed = 0.0
            while True:
                if (agent.shipper and agent.shipper.panel_url and not args.no_ship
                        and time.time() - refreshed >= max(60, args.config_refresh)):
                    refreshed = time.time()
                    try:
                        agent.apply_server_config()
                    except Exception as e:
                        print(f"[clipboard-watch] config panel tidak bisa ditarik: {e}")
                try:
                    summary = agent.run_endpoint(
                        ship=not args.no_ship,
                        vectors=["clipboard"],
                        apply_prevent=args.prevent,
                    )
                    if summary.get("hits"):
                        print(f"  clipboard: {summary['hits']} hit, "
                              f"{summary.get('shipped', 0)} terkirim")
                except Exception as e:
                    log_path = _log_crash(args.config, e)
                    print(f"[clipboard-watch] error: {e}", file=sys.stderr)
                    if log_path:
                        print(f"[clipboard-watch] traceback: {log_path}", file=sys.stderr)
                # CAKRA-67: di antara dua scan clipboard, jendela aktif dicek tiap
                # 0,25 detik; pindah ke WhatsApp/Zoom dengan clipboard sensitif
                # diperiksa sebelum pengguna sempat menempel.
                _chat_watch(agent, args, max(1, args.endpoint_interval))

        if args.endpoint:
            # Task clipboard (tiap 5 menit) juga ikut kebijakan panel terbaru.
            if agent.shipper and agent.shipper.panel_url and not args.no_ship:
                try:
                    agent.apply_server_config()
                except Exception as e:
                    print(f"[endpoint] config panel tidak bisa ditarik: {e}")
            summary = agent.run_endpoint(ship=not args.no_ship,
                                         vectors=args.endpoint_vector,
                                         apply_prevent=args.prevent)
            print("\n=== ENDPOINT SCAN ===")
            print(f"  terpindai : {summary['scanned']}")
            print(f"  terdeteksi: {summary['hits']}")
            print(f"  terkirim  : {summary.get('shipped', 0)}"
                  + (f" (antre: {summary.get('queued_pending', 0)})" if summary.get('queued_pending') else ""))
            for vec, n in summary.get("by_vector", {}).items():
                print(f"    - {vec}: {n} hit")

        if args.daemon:
            print("=== DLP AGENT DAEMON ===")
            print(f"  interval scan   : {args.interval}s")
            print(f"  config refresh  : {args.config_refresh}s")
            if agent.shipper:
                agent._start_updater()   # CAKRA-90: sebelum tarik config pertama
                cfg = agent.apply_server_config()
                if cfg:
                    print(f"  server mode     : {agent.config.get('mode')}")
                    print(f"  kebijakan panel : versi {cfg.get('policy_version', 0)} "
                          f"({cfg.get('policy_state', 'local')})")
                    print(f"  playbook        : verified={cfg['verified']} "
                          f"count={len(cfg['playbooks'])}")
            agent.run_daemon(interval=args.interval,
                             config_refresh=args.config_refresh,
                             apply_prevent=args.prevent,
                             vectors=agent.config.get("daemon_vectors"))

        ran_something = any([args.scan, args.simulate, args.report, args.anomaly, args.all,
                              args.watch, args.endpoint, args.daemon, args.clipboard_watch,
                              args.malware_scan,
                              args.enforce_usb_block, args.enforce_usb_unblock])
        if not ran_something:
            parser.print_help()
    except Exception as exc:
        log_path = _log_crash(args.config, exc)
        print(f"[runtime] agent error: {exc}", file=sys.stderr)
        if log_path:
            print(f"[runtime] traceback: {log_path}", file=sys.stderr)
        return 1
    finally:
        agent.close()


if __name__ == "__main__":
    raise SystemExit(main())
