#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 EVENT BLOKIR USB (CAKRA-78)
==============================================================================

Blokir USB dari panel (CAKRA-63, usb_policy.py) bekerja di level Windows
(WriteProtect / disk read-only): salinan ke USB gagal sebelum agen melihat
filenya, jadi tidak pernah ada event DLP. Modul ini mengisi celah itu:

  1. USB storage dicolok saat kebijakan panel memblokir -> SATU event DLP
     (action=block, tujuan removable, nama/serial perangkat, aturan
     "usb-policy:<policy_id>"), dedup per perangkat dalam jendela singkat.
  2. Tulis ke USB yang ditolak Windows -> event DLP per file (path, proses,
     user), dedup per file+proses. Sumbernya audit "Removable Storage"
     (Security log 4656/4663, Audit Failure, Task 12802). Subkategori audit
     dinyalakan oleh installer (Install-PythonAgent.ps1) dan sekali per start
     oleh agen bila berjalan sebagai admin/SYSTEM. Tanpa hak itu: dicatat di
     log, hanya event (1) yang dikirim.

Semua best-effort: kegagalan apa pun dicatat dan tidak pernah menjatuhkan
agen. Event dibentuk lewat CakraShipper.build_event (to_event di bawah).
==============================================================================
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

IS_WINDOWS = sys.platform == "win32"

# auditpol: subkategori "Removable Storage" (Object Access)
REMOVABLE_STORAGE_GUID = "{0CCE9245-69AE-11D9-BED3-505054503030}"
TASK_REMOVABLE_STORAGE = 12802
AUDIT_FAILURE = 0x0010000000000000
EVENT_IDS = (4656, 4663)
# WriteData | AppendData | WriteEA | WriteAttributes | DELETE
WRITE_BITS = 0x2 | 0x4 | 0x10 | 0x100 | 0x10000
DEFAULT_WINDOW = 300
LOOKBACK_MS = 15 * 60 * 1000
AUDIT_RETRY_SECONDS = 3600
READ_BACKOFF_SECONDS = 600
MAX_PER_TICK = 50
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_DEVICE_PREFIX = re.compile(r"^(\\Device\\[^\\]+)(\\.*)?$", re.I)


def _settings(cfg):
    sect = (cfg or {}).get("usb_block_events")
    return sect if isinstance(sect, dict) else {}


# ------------------------------------------------------------------------------
# Akses Windows (di test diganti fungsi palsu)
# ------------------------------------------------------------------------------
def _run(cmd, timeout=30):
    kwargs = {"capture_output": True, "text": True, "timeout": timeout,
              "encoding": "utf-8", "errors": "replace"}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    proc = subprocess.run(cmd, **kwargs)
    return proc.returncode, (proc.stdout or ""), (proc.stderr or "")


def _default_drives():
    """{"E:": {"label", "serial"}} untuk drive USB/removable yang terpasang."""
    try:
        from endpoint_visibility import USBCollector
        out = {}
        for drive, info in (USBCollector.list_removable() or {}).items():
            if not IS_WINDOWS:
                # CAKRA-65: di Linux kuncinya titik mount (/media/<user>/<label>)
                out[str(drive).rstrip("/") or str(drive)] = dict(info or {})
                continue
            letter = str(drive).rstrip("\\/").rstrip(":")[-1:].upper()
            if letter:
                out["%s:" % letter] = dict(info or {})
        return out
    except Exception:
        return {}


def _default_details(root):
    try:
        import data_flow
        return data_flow.usb_details(root)
    except Exception:
        return {}


def _default_dos_device(letter):
    """'E:' -> '\\Device\\HarddiskVolume7' (QueryDosDeviceW)."""
    if not IS_WINDOWS:
        return ""
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.kernel32.QueryDosDeviceW(letter, buf, 1024):
            return buf.value
    except Exception:
        pass
    return ""


def _default_wevtutil(xpath, limit=200):
    code, out, err = _run(["wevtutil", "qe", "Security", "/q:" + xpath, "/f:xml",
                           "/c:%d" % max(1, int(limit)), "/rd:true"])
    if code != 0:
        raise RuntimeError((err or out or "wevtutil gagal").strip()[:300])
    return out


# ------------------------------------------------------------------------------
# Parsing Security log
# ------------------------------------------------------------------------------
def parse_events(xml_text):
    """Event 4656/4663 Removable Storage yang gagal (Audit Failure), urut record id.

    wevtutil /f:xml memberi event berderet tanpa root; dibungkus dulu."""
    import xml.etree.ElementTree as ET
    text = (xml_text or "").strip()
    if not text:
        return []
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    try:
        root = ET.fromstring("<Events>%s</Events>" % text)
    except ET.ParseError:
        return []
    out = []
    for ev in root.iter("{%s}Event" % _NS["e"]):
        try:
            eid = int(ev.findtext("e:System/e:EventID", default="0", namespaces=_NS) or 0)
            if eid not in EVENT_IDS:
                continue
            task = int(ev.findtext("e:System/e:Task", default="0", namespaces=_NS) or 0)
            if task and task != TASK_REMOVABLE_STORAGE:
                continue
            kw = ev.findtext("e:System/e:Keywords", default="0", namespaces=_NS) or "0"
            if not int(kw, 16 if kw.lower().startswith("0x") else 10) & AUDIT_FAILURE:
                continue
            rid = int(ev.findtext("e:System/e:EventRecordID", default="0",
                                  namespaces=_NS) or 0)
            ts = time.time()
            tel = ev.find("e:System/e:TimeCreated", _NS)
            if tel is not None and tel.attrib.get("SystemTime"):
                raw = tel.attrib["SystemTime"].replace("Z", "+00:00")
                raw = re.sub(r"\.(\d{6})\d+", r".\1", raw)  # 7 digit pecahan detik
                ts = datetime.fromisoformat(raw).timestamp()
            data = {}
            for d in ev.findall("e:EventData/e:Data", _NS):
                data[str(d.attrib.get("Name") or "")] = (d.text or "").strip()
            out.append({"event_id": eid, "record_id": rid, "ts": ts, "data": data})
        except Exception:
            continue
    out.sort(key=lambda x: x["record_id"])
    return out


def _is_write(data):
    mask = str(data.get("AccessMask") or "").strip()
    if not mask:
        return True
    try:
        return bool(int(mask, 16 if mask.lower().startswith("0x") else 10) & WRITE_BITS)
    except ValueError:
        return True


def to_dos_path(object_name, dos_map):
    """'\\Device\\HarddiskVolume7\\a\\b.xlsx' -> ('E:', 'E:\\a\\b.xlsx').
    Tanpa pemetaan: ('', nama asli)."""
    name = str(object_name or "").strip()
    m = _DEVICE_PREFIX.match(name)
    if m:
        for letter, dev in (dos_map or {}).items():
            if dev and dev.lower() == m.group(1).lower():
                return letter, letter + (m.group(2) or "\\")
    m = re.match(r"^([A-Za-z]:)(\\.*)?$", name)
    if m:
        return m.group(1).upper(), m.group(1).upper() + (m.group(2) or "\\")
    return "", name


# ------------------------------------------------------------------------------
class UsbBlockReporter:
    """Mengubah blokir USB yang tidak terlihat agen menjadi catatan event.

    tick() dipanggil loop daemon (setiap ~10 detik) dan mengembalikan daftar
    catatan baru; to_event() mengubahnya menjadi event shipper."""

    def __init__(self, state_dir, cfg=None, log_fn=print, drives_fn=None,
                 details_fn=None, dos_fn=None, wevtutil_fn=None, run_fn=None,
                 is_windows=None, now_fn=time.time):
        sect = _settings(cfg)
        self.enabled = bool(sect.get("enabled", True))
        self.audit_wanted = bool(sect.get("audit", True))
        self.window = max(30, int(sect.get("dedup_seconds") or DEFAULT_WINDOW))
        self.path = os.path.join(state_dir, "usb_block_events.json")
        self.log = log_fn
        self.drives_fn = drives_fn or _default_drives
        self.details_fn = details_fn or _default_details
        self.dos_fn = dos_fn or _default_dos_device
        self.wevtutil_fn = wevtutil_fn or _default_wevtutil
        self.run_fn = run_fn or _run
        self.is_windows = IS_WINDOWS if is_windows is None else bool(is_windows)
        self.now = now_fn
        self.audit_state = "unknown"   # unknown | on | off
        self.audit_detail = ""
        self._audit_checked = 0.0
        self._read_after = 0.0
        st = self._load()
        self.present = set(st.get("present") or [])
        self.sent = {str(k): float(v) for k, v in (st.get("sent") or {}).items()}
        self.record_id = int(st.get("record_id") or 0)

    # -- state -----------------------------------------------------------
    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    def _save(self):
        now = self.now()
        self.sent = {k: v for k, v in self.sent.items() if now - v < self.window}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"present": sorted(self.present), "sent": self.sent,
                           "record_id": self.record_id}, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self.log("[usb-block] gagal menyimpan state: %s" % e)

    def _fresh(self, key):
        now = self.now()
        last = self.sent.get(key)
        if last is not None and now - last < self.window:
            return False
        self.sent[key] = now
        return True

    # -- audit Removable Storage ------------------------------------------
    def ensure_audit(self):
        """Nyalakan audit Failure subkategori Removable Storage (idempoten,
        sekali per start; diulang tiap jam bila gagal). True bila aktif."""
        if not self.audit_wanted:
            self.audit_state, self.audit_detail = "off", "dimatikan di config"
            return False
        if not self.is_windows:
            self.audit_state, self.audit_detail = "off", "bukan Windows"
            return False
        now = self.now()
        if self.audit_state == "on" or (
                self.audit_state == "off" and now - self._audit_checked < AUDIT_RETRY_SECONDS):
            return self.audit_state == "on"
        self._audit_checked = now
        try:
            code, out, err = self.run_fn(["auditpol", "/set",
                                          "/subcategory:" + REMOVABLE_STORAGE_GUID,
                                          "/failure:enable"])
        except Exception as e:
            code, out, err = 1, "", str(e)
        if code == 0:
            self.audit_state, self.audit_detail = "on", ""
            self.log("[usb-block] audit Removable Storage (Failure) aktif")
            return True
        self.audit_state = "off"
        self.audit_detail = ((err or out or "auditpol gagal").strip())[:200]
        self.log("[usb-block] audit Removable Storage tidak bisa dinyalakan (butuh "
                 "admin/SYSTEM): %s. Hanya event saat USB dicolok yang dikirim."
                 % self.audit_detail)
        return False

    # -- tick ------------------------------------------------------------
    def tick(self, blocked, policy_id="", user_fn=None):
        """Catatan baru (list of dict). blocked = kebijakan panel memblokir
        dan blokir benar-benar terpasang (usb_state 'blocked')."""
        if not self.enabled:
            return []
        out = []
        try:
            drives = self.drives_fn() or {}
        except Exception:
            drives = {}
        if not blocked:
            # blokir mati: USB yang terpasang dilupakan, nanti dilaporkan lagi
            if self.present:
                self.present = set()
                self._save()
            return []
        rule = "usb-policy:%s" % (policy_id or "panel")
        user = None

        def who():
            nonlocal user
            if user is None:
                try:
                    user = str((user_fn or (lambda: ""))() or "")
                except Exception:
                    user = ""
            return user

        now_present = set()
        for letter, info in sorted(drives.items()):
            info = info or {}
            vol = str(info.get("serial") or "")
            key = "%s|%s" % (letter, vol or str(info.get("label") or ""))
            now_present.add(key)
            if key in self.present:
                continue
            root = letter + "\\" if self.is_windows else letter
            det = {}
            try:
                det = dict(self.details_fn(root) or {})
            except Exception:
                det = {}
            name = det.get("dest_device_name") or str(info.get("label") or "")
            serial = det.get("dest_device_serial") or (("VOL-" + vol) if vol else "")
            if not self._fresh("dev:%s" % (serial or key)):
                continue
            out.append({
                "kind": "usb_connect", "ts": self.now(), "policy": rule,
                "drive": letter, "destination": root, "path": "",
                "user": who(), "process": "",
                "dest_device_name": name, "dest_device_serial": serial,
                "key": "dev:%s:%s" % (serial or key, int(self.now() // self.window)),
            })
        self.present = now_present
        try:
            out.extend(self._denied_writes(rule, drives, who))
        except Exception as e:  # never crash the agent loop
            self.log("[usb-block] baca audit gagal: %s" % e)
            self._read_after = self.now() + READ_BACKOFF_SECONDS
        self._save()
        return out

    def _denied_writes(self, rule, drives, who):
        if not self.ensure_audit() or self.now() < self._read_after:
            return []
        ids = " or ".join("EventID=%d" % x for x in EVENT_IDS)
        xpath = ("*[System[(%s) and Task=%d and band(Keywords,%d) and EventRecordID>%d "
                 "and TimeCreated[timediff(@SystemTime) <= %d]]]"
                 % (ids, TASK_REMOVABLE_STORAGE, AUDIT_FAILURE, self.record_id, LOOKBACK_MS))
        try:
            events = parse_events(self.wevtutil_fn(xpath))
        except Exception as e:
            self.log("[usb-block] Security log tidak terbaca (%s); dicoba lagi 10 menit "
                     "lagi" % str(e)[:200])
            self._read_after = self.now() + READ_BACKOFF_SECONDS
            return []
        if events and max(x["record_id"] for x in events) < self.record_id:
            self.record_id = 0   # log dibersihkan / diputar
        # pemetaan \Device\HarddiskVolumeN -> huruf drive, hanya bila ada event;
        # semua huruf (USB bisa sudah dicabut saat log dibaca), USB terpasang dulu
        dos_map = {}
        if any(x["record_id"] > self.record_id for x in events):
            letters = list(drives) + ["%s:" % chr(c) for c in range(ord("D"), ord("Z") + 1)]
            for letter in dict.fromkeys(letters):
                try:
                    dev = self.dos_fn(letter) or ""
                except Exception:
                    dev = ""
                if dev and dev not in dos_map.values():
                    dos_map[letter] = dev
        out = []
        for item in events:
            if item["record_id"] <= self.record_id:
                continue
            self.record_id = item["record_id"]
            data = item["data"]
            if not _is_write(data):
                continue
            letter, path = to_dos_path(data.get("ObjectName"), dos_map)
            if not path or path.endswith("\\"):
                continue   # akar volume: sudah dilaporkan sebagai USB dicolok
            proc = str(data.get("ProcessName") or "")
            if not self._fresh("file:%s|%s" % (path.lower(), proc.lower())):
                continue
            acct = str(data.get("SubjectUserName") or "")
            if not acct or acct.endswith("$") or acct.upper() in ("SYSTEM", "-"):
                acct = who()
            det = {}
            if letter:
                try:
                    det = dict(self.details_fn(letter + "\\") or {})
                except Exception:
                    det = {}
            info = drives.get(letter) or {}
            out.append({
                "kind": "write_denied", "ts": item["ts"], "policy": rule,
                "drive": letter, "destination": (letter + "\\") if letter else "removable",
                "path": path[:1024], "user": acct, "process": proc[:260],
                "dest_device_name": det.get("dest_device_name") or str(info.get("label") or ""),
                "dest_device_serial": det.get("dest_device_serial") or "",
                "key": "rec:%d:%s" % (item["record_id"], path.lower()),
            })
            if len(out) >= MAX_PER_TICK:
                break
        return out


# ------------------------------------------------------------------------------
def to_event(shipper, rec, host=""):
    """Catatan UsbBlockReporter -> event ingest (skema CakraShipper.build_event)."""
    write = rec.get("kind") == "write_denied"
    code = "USB_WRITE_DENIED" if write else "USB_POLICY_BLOCK"
    finding = {"data_class": "USB", "confidence": 1.0, "validators": ["usb-policy"],
               "match_count": 1, "evidence": ""}
    flow = {"direction": "out",
            "dest_device_name": rec.get("dest_device_name") or "",
            "dest_device_serial": rec.get("dest_device_serial") or ""}
    proc = str(rec.get("process") or "")
    if proc:
        flow["origin_app"] = re.split(r"[\\/]", proc)[-1]
    ev = shipper.build_event(
        finding, policy=rec.get("policy") or "usb-policy", dest_type="removable",
        destination=rec.get("destination") or "removable", path=rec.get("path") or "",
        bytes_=0, action="block", flow=flow, user=rec.get("user") or None,
        extra={"usb_block": rec.get("kind"), "process_name": proc or None})
    ev["ts"] = int(rec.get("ts") or time.time())
    host = host or getattr(shipper, "host", "") or ""
    ev.update({
        "event_id": hashlib.sha256(("usb-block|%s|%s" % (host.lower(), rec.get("key") or ""))
                                   .encode("utf-8")).hexdigest(),
        "activity": "removable",
        "score": 1.0,
        "strength": "strong",
        "reason_codes": [code],
        "audit": False,   # blokir USB panel berlaku juga di mode audit (CAKRA-63)
    })
    return ev
