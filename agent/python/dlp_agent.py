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
import shutil
import hashlib
import platform
import argparse
import getpass
from datetime import datetime, timedelta
from collections import defaultdict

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

# --- Library opsional untuk FITUR BARU: realtime monitoring ---
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False

import copy
import evidence_mask
import data_flow
import agent_policy
import scan_limits  # CAKRA-39: per-file timeout + CPU throttle
import dlp_detect

# --- CAKRA-39: extractor dokumen tim (dibatasi, tanpa makro); opsional ---
try:
    from dlp_document import extract_document as _extract_document
    HAS_DOCUMENT_EXTRACTOR = True
except ImportError:
    HAS_DOCUMENT_EXTRACTOR = False

# --- Integrasi server Cakra (opsional; agent tetap jalan standalone tanpa ini) ---
try:
    from cakra_shipper import CakraShipper
    HAS_SHIPPER = True
except ImportError:
    HAS_SHIPPER = False

# --- Vektor endpoint (clipboard/USB/print/cloud/network/local), opsional ---
try:
    from endpoint_vectors import (ClipboardScanner, RemovableScanner, PrintScanner,
                                  CloudScanner, NetworkScanner, WatchPathScanner,
                                  UsbWriteProtect)
    HAS_VECTORS = True
except ImportError:
    HAS_VECTORS = False

# --- Library opsional untuk FITUR BARU: enforcement endpoint khusus Windows ---
try:
    import winreg  # hanya ada di Windows
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False

CURRENT_OS = platform.system()  # "Windows", "Linux", atau "Darwin" (macOS)


# ==============================================================================
# 0. KONFIGURASI & DATABASE
# ==============================================================================

def load_config(path="dlp_config.json"):
    """Memuat semua parameter dari file JSON agar mudah dicustom tanpa ubah kode."""
    # utf-8-sig: Windows PowerShell 5.1 menulis file UTF-8 dengan BOM
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def init_db(db_path):
    """
    Menyiapkan database SQLite untuk menyimpan log aktivitas (fitur 6: monitoring).
    check_same_thread=False dibutuhkan karena mode realtime (--watch) memanggil
    write_log dari thread watchdog yang berbeda dari thread utama; aman di sini
    karena tiap write dilakukan sekuensial lewat callback event, bukan paralel.
    """
    conn = sqlite3.connect(db_path, check_same_thread=False)
    cur = conn.cursor()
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
    conn.commit()
    return conn


def write_log(conn, user, file_path, label, detected_types, channel, action_taken, detail=""):
    """Mencatat satu baris aktivitas ke database (dipakai oleh semua modul)."""
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO activity_log (timestamp, user, file_path, label, detected_types, channel, action_taken, detail) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (datetime.now().isoformat(timespec="seconds"), user, file_path, label,
         ",".join(detected_types), channel, action_taken, detail)
    )
    conn.commit()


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

    def inspect_text(self, text):
        """
        Fitur 2a: inspeksi string/pesan langsung.
        Mengembalikan dict {jenis: jumlah} yang sudah lolos validator —
        bukan sekadar regex cocok, supaya false positive tertekan.
        """
        return {name: len(valid) for name, valid in self._valid_matches(text).items()}

    def _valid_matches(self, text):
        """{jenis: [teks cocok yang lolos validator]}. Teks ini tidak boleh
        disimpan atau dikirim; pakai evidence_mask.build()."""
        found = {}
        for name, regex in self.patterns.items():
            matches = [m if isinstance(m, str) else "".join(m) for m in regex.findall(text)]
            if not matches:
                continue
            if name == "kartu_kredit":
                valid = [m for m in matches if self._kartu_valid(m)]
            elif name == "nik":
                valid = [m for m in matches if self._nik_valid(m)]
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
        return list(self.inspect_text(text).keys())

    # Pemetaan jenis data -> kelas data DLP (dipakai event ke server).
    _DATA_CLASS = {
        "nik": "PII",
        "kartu_kredit": "PCI",
        "aws_key": "CREDENTIAL", "aws_access_key": "CREDENTIAL",
        "private_key": "CREDENTIAL",
        "password": "CREDENTIAL", "kata_sandi": "CREDENTIAL", "credential": "CREDENTIAL",
        "kata_kunci_rahasia": "CONFIDENTIAL",
        "email": "PII",
    }

    def inspect_rich(self, text, source=""):
        """
        Versi kaya inspect_text untuk event ke server Cakra.
        Mengembalikan dict mirip Finding di agent PowerShell lama:
        {verdict, validators, match_count, data_class, confidence, evidence}
        """
        matched = self._valid_matches(text)
        found = {name: len(v) for name, v in matched.items()}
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
        strong = {"nik", "kartu_kredit", "aws_key", "aws_access_key", "private_key"}
        if any(v in strong for v in validators):
            confidence = 0.97 if match_count >= 1 else 0.9
        elif validators:
            confidence = 0.8
        else:
            confidence = 0.0
        evidence = ""
        if verdict:  # CAKRA-37: masked, never the text itself
            evidence = evidence_mask.build(
                (name, value) for name, values in matched.items() for value in values[:2])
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
    def extract_text(file_path):
        """
        Mengekstrak teks dari berbagai format file agar bisa diinspeksi.
        Mengembalikan None jika formatnya tidak didukung atau gagal dibaca,
        supaya pemanggil bisa membedakan "kosong" vs "tidak terbaca".
        """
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
        """Mengelola kunci enkripsi Fernet (disimpan di file lokal, demi kesederhanaan demo)."""
        key_path = os.path.join(self.config["encrypted_dir"], "dlp_secret.key")
        if os.path.exists(key_path):
            with open(key_path, "rb") as f:
                key = f.read()
        else:
            key = Fernet.generate_key()
            with open(key_path, "wb") as f:
                f.write(key)
        return Fernet(key)

    def execute(self, action, user, file_path, label, detected_types, channel, rule_name):
        """Router utama: panggil fungsi sesuai jenis action."""
        if action == "block":
            detail = self._block(file_path)
        elif action == "encrypt":
            detail = self._encrypt(file_path)
        elif action == "alert":
            detail = self._alert(user, file_path, label, channel, rule_name)
        else:  # "log"
            detail = "Dicatat tanpa tindakan tambahan."

        write_log(self.conn, user, file_path, label, detected_types, channel, action,
                   f"[{rule_name}] {detail}")
        return detail

    def _block(self, file_path):
        """Fitur 4a: pindahkan file ke folder karantina, mencegah ia 'keluar'."""
        if not os.path.exists(file_path):
            return "Diblokir (simulasi - file sumber tidak ditemukan di demo)."
        dest = os.path.join(self.config["quarantine_dir"], os.path.basename(file_path))
        try:
            shutil.copy2(file_path, dest)  # copy2 dipakai di demo agar file asli tidak hilang
            return f"Diblokir & disalin ke karantina: {dest}"
        except Exception as e:
            return f"Diblokir (gagal menyalin ke karantina: {e})"

    def _encrypt(self, file_path):
        """Fitur 4b: enkripsi file. Pakai Fernet (AES) jika library tersedia."""
        if not os.path.exists(file_path):
            return "Enkripsi dilewati (file sumber tidak ditemukan di demo)."
        dest = os.path.join(self.config["encrypted_dir"], os.path.basename(file_path) + ".enc")
        with open(file_path, "rb") as f:
            raw = f.read()
        if HAS_CRYPTO:
            encrypted = self._fernet.encrypt(raw)
            with open(dest, "wb") as f:
                f.write(encrypted)
            return f"Dienkripsi (Fernet/AES) -> {dest}"
        else:
            # Fallback DEMO SAJA - BUKAN enkripsi aman, jangan dipakai di produksi.
            obfuscated = bytes(b ^ 0xAA for b in raw)
            with open(dest, "wb") as f:
                f.write(obfuscated)
            return f"Dienkripsi (fallback XOR demo, install 'cryptography' untuk AES asli) -> {dest}"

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
        Menulis udev rule untuk menolak mount removable storage (USB flash disk).
        Rule ditulis ke /etc/udev/rules.d/99-dlp-usb-block.rules lalu me-reload udev.
        WAJIB dijalankan sebagai root. Ini DEMO yang blok semua USB storage secara
        kasar (tidak granular per-label); di produksi biasanya dikombinasikan
        dengan USBGuard untuk kontrol lebih presisi per perangkat.
        """
        rule_path = "/etc/udev/rules.d/99-dlp-usb-block.rules"
        rule_content = (
            'SUBSYSTEM=="block", ATTRS{removable}=="1", RUN+="/bin/sh -c \'echo 1 > '
            '/sys$env{DEVPATH}/../authorized\'"\n'
            if block else ""
        )
        try:
            if block:
                with open(rule_path, "w") as f:
                    f.write(rule_content)
                detail = f"Rule ditulis ke {rule_path}."
            else:
                if os.path.exists(rule_path):
                    os.remove(rule_path)
                detail = f"Rule {rule_path} dihapus (USB kembali normal)."

            # reload udev agar rule langsung berlaku
            reload_result = os.system("udevadm control --reload-rules && udevadm trigger")
            if reload_result != 0:
                detail += " (Peringatan: reload udev gagal, kemungkinan tidak berjalan sebagai root.)"
            return {"status": "success", "detail": detail}
        except PermissionError:
            return {"status": "error", "detail": "Izin ditolak. Jalankan skrip sebagai root (sudo)."}
        except Exception as e:
            return {"status": "error", "detail": f"Gagal menulis udev rule: {e}"}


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

    def export_csv(self, filename="laporan_dlp.csv"):
        """Fitur 6b: ekspor seluruh log mentah ke CSV untuk audit detail."""
        cur = self.conn.cursor()
        cur.execute("SELECT timestamp, user, file_path, label, detected_types, channel, action_taken, detail FROM activity_log")
        rows = cur.fetchall()
        path = os.path.join(self.report_dir, filename)
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "user", "file_path", "label", "detected_types", "channel", "action_taken", "detail"])
            writer.writerows(rows)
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

class DLPAgent:
    """Kelas utama yang menyatukan ketujuh fitur menjadi satu alur kerja."""

    def __init__(self, config_path="dlp_config.json"):
        self.config = load_config(config_path)
        self.conn = init_db(self.config["actions_config"]["log_db_path"])

        # CAKRA-35: nilai dari file lokal, dasar sebelum kebijakan panel diterapkan
        self.local_config = copy.deepcopy(self.config)
        self.inspector = ContentInspector(self.config)
        self.classifier = DataClassifier(self.config, self.inspector)
        self.policy = PolicyEngine(self.config)
        self.actions = ActionHandler(self.config, self.conn)
        self.endpoint = EndpointControl(self.config)
        self.os_enforcer = OSEndpointEnforcer(self.config)
        self.reporter = Reporter(self.conn, self.config["actions_config"]["report_dir"])
        self.anomaly = AnomalyDetector(self.config, self.conn)

        # --- Integrasi server Cakra + vektor endpoint (port dari agent lama) ---
        # State dir menampung antrean offline (queue.jsonl) dan cache dedup.
        self.state_dir = self.config.get("agent_state_dir") or os.path.join(
            os.path.dirname(os.path.abspath(config_path)), "state")
        os.makedirs(self.state_dir, exist_ok=True)
        self._dedup_path = os.path.join(self.state_dir, "dedup.json")
        self._dedup = self._load_dedup()   # kunci sebelum 2.6 (hanya dibaca)
        self.shipper = None
        self.vectors = None
        if HAS_SHIPPER:
            self.shipper = CakraShipper(self.config, self.state_dir,
                                        log_fn=lambda *a: print(*a))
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
        # CAKRA-35: kebijakan terakhir yang valid dari panel (bila ada) langsung
        # dipakai, juga saat panel tidak terjangkau.
        self.policy_store = agent_policy.PolicyStore(self.state_dir, self.config,
                                                     log_fn=lambda *a: print(*a))
        if self.policy_store.policy:
            self.config = agent_policy.apply_to_config(self.config, self.local_config,
                                                       self.policy_store.policy)
        # CAKRA-39: pipeline deteksi bertahap + log keputusan + dedup baru
        self.decisions = dlp_detect.DecisionRecorder(
            self.state_dir, self.config.get("decision_log_max_mb", 4))
        self.deduper = dlp_detect.Deduper(
            os.path.join(self.state_dir, "dedup2.json"),
            dlp_detect.setting(self.config, "dedup_window_seconds"))
        self._build_detector()
        self._build_vectors()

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
        self.vectors = {
            "clipboard": ClipboardScanner(),
            "removable": RemovableScanner(exts=exts, max_files=max_files),
            "print": PrintScanner(),
            "cloud": CloudScanner(self.config.get("cloud_paths"), exts=exts,
                                  max_files=max_files),
            "network": NetworkScanner(self.config.get("network_paths"), exts=exts,
                                      max_files=max_files),
            "local": WatchPathScanner(self.config.get("watch_paths")
                                      or self.config.get("scan_paths"), exts=exts,
                                      max_files=max_files),
        }
        if self.watcher is not None:
            self.watcher.exts = {e.lower() for e in exts} if exts else self.watcher.exts

    def enabled_vectors(self):
        """Vektor yang tidak dimatikan kebijakan panel."""
        channels = self.config.get("policy_channels") or {}
        return [n for n in (self.vectors or {}) if channels.get(n, True)]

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

    def _dedup_key(self, dest_type, path, validators, extra=""):
        """extra (file hash, masked clipboard sample) makes changed content at
        the same path a new event; without it the key is the pre-2.4 key."""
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
            print("  Catatan: fitur ini butuh hak Administrator (Windows) / root (Linux).")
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
            return {"scanned": 0, "hits": 0, "shipped": 0, "by_vector": {}}

        mode = str(self.config.get("mode", "detect")).lower()
        enabled = self.enabled_vectors()
        selected = [v for v in (vectors or list(self.vectors.keys())) if v in enabled]
        # Daftar destination yang boleh diblokir server (None = belum sinkron)
        server_prevent = self.config.get("server_prevent_destinations")
        server_report = self.config.get("server_report_destinations")
        summary = {"scanned": 0, "hits": 0, "shipped": 0, "by_vector": {}}
        batch = []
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
            if cand["dest_type"] == "clipboard" and cand.get("text") is not None:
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
                self._decide([dlp_detect.FILE_TOO_LARGE], cand)
                continue
            path = cand["path"]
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
                continue
            self._decide(decision["reason_codes"], cand, decision)
            summary["hits"] += 1
            summary["by_vector"][name] += 1
            # label untuk aksi lokal: gunakan klasifikasi folder/konten
            label, _types = self._classify_text(path, finding["validators"])
            channel = self._channel_for(activity)
            dest_ok = server_prevent is None or activity in server_prevent
            # detect -> report. prevent -> block hanya untuk temuan kuat
            # (skor >= confidence_strong), bukan mode audit, dan tujuan diizinkan.
            strong = decision.get("strength") == "strong"
            action = "report"
            rule_name = "endpoint-detect"
            if mode == "prevent" and (audit or not strong):
                rule_name = "endpoint-detect:%s" % ("audit" if audit else "not-strong")
            elif mode == "prevent":
                if not self.endpoint.is_allowed(label, channel):
                    action = "block"
                    rule_name = "endpoint-policy:%s" % channel
                elif dest_ok and activity in ("removable", "clipboard", "print"):
                    action = "block"
                    rule_name = "endpoint-prevent:%s" % activity
            if apply_prevent and action == "block":
                detail = self._apply_local_prevent(cand, label)
                rule_name += " | %s" % detail
            flow = self._flow_fields(cand)
            # catat lokal (fitur yang sudah ada)
            write_log(self.conn, self.shipper.user if self.shipper else "local",
                      path, label, finding["validators"], channel,
                      action, detail=rule_name + self._flow_note(flow))
            # bentuk event untuk server. Tujuan yang tidak ada di daftar prevent
            # maupun report kebijakan panel hanya dicatat lokal (CAKRA-35).
            listed = server_prevent is None or server_report is None or \
                activity in set(server_prevent) | set(server_report)
            if ship and self.shipper and listed:
                ev = self.shipper.build_event(
                    finding, policy=cand["policy"], dest_type=activity,
                    destination=cand["destination"], path=path,
                    bytes_=self._safe_size(path), action=action, flow=flow)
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

    def _inspect(self, cand):
        """Pipeline CAKRA-39 untuk satu kandidat -> finding (dict untuk
        build_event) dengan keputusan di finding["decision"]. Hasil file
        disimpan per (path, ukuran, mtime) sehingga file yang tidak berubah
        tidak dibaca ulang."""
        if cand.get("text") is not None:
            text = cand["text"]
            decision = self.detector.inspect(text) if text else None
            return dlp_detect.as_finding(decision, source=cand["path"]) if decision else None
        path = cand["path"]
        try:
            st = os.stat(path)
            stamp = (os.path.normcase(os.path.abspath(path)), st.st_size, int(st.st_mtime_ns))
        except OSError:
            stamp = None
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
        if cand.get("sha256") and self._is_dup(self._dedup_key(
                cand["dest_type"], cand["path"], validators, cand["sha256"])):
            return True
        bare = self._dedup_key(cand["dest_type"], cand["path"], validators)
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

    @staticmethod
    def _channel_for(dest_type):
        return {
            "removable": "usb", "clipboard": "clipboard", "print": "print",
            "cloud": "upload_web", "network": "email_eksternal", "local": "simpan_lokal",
        }.get(dest_type, "simpan_lokal")

    def _apply_local_prevent(self, cand, label):
        """
        Tindakan blokir nyata di endpoint (hanya dipanggil di mode prevent):
          - clipboard : kosongkan clipboard
          - print     : suspend job print
          - removable : set USB write-protect via registry
        Mengembalikan string detail untuk log.
        """
        ec = self.config.get("endpoint_control", {})
        dest = cand["dest_type"]
        if dest == "clipboard":
            if label not in ec.get("block_clipboard_for_labels", ["Rahasia"]):
                return "clipboard: label tidak masuk daftar blokir"
            scanner = (self.vectors or {}).get("clipboard")
            ok = scanner.clear() if scanner else False
            return "clipboard %s" % ("dikosongkan" if ok else "gagal dikosongkan")
        if dest == "print":
            if label not in ec.get("block_print_for_labels", ["Rahasia"]):
                return "print: label tidak masuk daftar blokir"
            ok = PrintScanner.suspend(cand.get("printer"), cand.get("job_id"))
            return "print job %s %s" % (cand.get("job_id"),
                                        "disuspend" if ok else "gagal disuspend")
        if dest == "removable":
            if label not in ec.get("block_usb_for_labels", ["Rahasia", "Internal"]):
                return "usb: label tidak masuk daftar blokir"
            res = UsbWriteProtect.set(True)
            return "usb write-protect: %s" % res["detail"]
        return "%s: tidak ada aksi lokal" % dest

    # ------------------------------------------------------------------
    # Sinkronisasi kebijakan dari server (mode, threshold, playbook)
    # ------------------------------------------------------------------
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
        info = self.shipper.fetch_playbooks(self.policy_store.headers())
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
        info["policy_version"] = self.policy_store.version
        info["policy_state"] = self.policy_store.state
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
                                                   self.policy_store.policy)
        rebuild = any(before.get(k) != self.config.get(k) for k in (
            "watch_paths", "cloud_paths", "network_paths", "file_extensions_to_scan"))
        self._build_detector()   # ambang, pengecualian, jendela dedup (CAKRA-39)
        if rebuild:
            self._build_vectors()
            self._sync_watcher()
        return True

    # ------------------------------------------------------------------
    # Loop daemon untuk Windows service: scan vektor + flush + refresh config
    # ------------------------------------------------------------------
    def run_daemon(self, interval=60, config_refresh=300, stop_event=None,
                   apply_prevent=False):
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
        if HAS_VECTORS and self.vectors and self.config.get("realtime_watch", True) \
                and data_flow.HAS_WATCHDOG and self.watcher is None:
            self.watcher = data_flow.FlowWatcher(self.config.get("file_extensions_to_scan"))
        settle = float(self.config.get("watch_settle_seconds", 1.5))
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
                summary = self.run_endpoint(ship=True, apply_prevent=apply_prevent)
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
                    self._stop_watcher()
                    return
                if self.watcher is None:
                    time.sleep(1)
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
                    resync = time.time() + 10
        self._stop_watcher()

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

def main():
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
    args = parser.parse_args()

    agent = DLPAgent(config_path=args.config)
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

        if args.enforce_usb_block:
            agent.run_usb_enforcement(block=True)

        if args.enforce_usb_unblock:
            agent.run_usb_enforcement(block=False)

        if args.watch:
            agent.run_watch(poll_interval_seconds=args.poll_interval)
            return  # --watch itu loop tanpa henti, jangan sampai lanjut ke finally lalu keluar ganda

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
                cfg = agent.apply_server_config()
                if cfg:
                    print(f"  server mode     : {agent.config.get('mode')}")
                    print(f"  kebijakan panel : versi {cfg.get('policy_version', 0)} "
                          f"({cfg.get('policy_state', 'local')})")
                    print(f"  playbook        : verified={cfg['verified']} "
                          f"count={len(cfg['playbooks'])}")
            agent.run_daemon(interval=args.interval,
                             config_refresh=args.config_refresh,
                             apply_prevent=args.prevent)

        ran_something = any([args.scan, args.simulate, args.report, args.anomaly, args.all,
                              args.watch, args.endpoint, args.daemon, args.enforce_usb_block,
                              args.enforce_usb_unblock])
        if not ran_something:
            parser.print_help()
    finally:
        agent.close()


if __name__ == "__main__":
    main()
