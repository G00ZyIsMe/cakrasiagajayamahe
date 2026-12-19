#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 KEBIJAKAN USB DARI PANEL (CAKRA-63)
==============================================================================

Panel (Pengaturan > Kontrol USB, atau REST API /api/v1/policies) menyalakan /
mematikan blokir USB. GET /api/dlp/agent/config membawa `policy_set`
bertanda tangan untuk PC ini (docs/API-KEBIJAKAN-USB.md). Modul ini:

  1. memeriksa set itu (PolicySetStore):
     - sidik kunci `key_sha256` = sidik `pubkey`, dan sama dengan pin lokal
       (policy_key_sha256 / -PolicyKeyPin, atau kunci kebijakan CAKRA-35, atau
       kunci set yang pernah diterima);
     - kunci >= 2048 bit, tanda tangan RS256 lewat policy_engine.verify_policy_set,
       plus signature_v2 (CAKRA-71) yang juga menutup tenant, host dan schema;
     - versi tidak boleh turun (tanda tertinggi di file/registry terpisah dari
       kebijakan CAKRA-35, terikat ke panel dan kunci); versi sama = tidak berubah;
     - tenant set dan setiap policies[].scope.tenant = tenant agen; host set
       (bila ada) = PC ini;
     - set yang valid disimpan apa adanya di state/policy_set.json dan
       diperiksa ulang saat start.
     Gagal = ditolak, set terakhir yang valid tetap berlaku (USB yang sedang
     diblokir tetap diblokir).
  2. menerapkan kontrol perangkat (UsbEnforcer) untuk SEMUA file, bukan hanya
     temuan: block_write -> read-only per perangkat (features.native_usb = on)
     atau registry WriteProtect; allow / tanpa kebijakan -> cabut, tetapi hanya
     yang dipasang modul ini. Tidak pernah dicabut karena agent crash atau
     panel tidak terjangkau: pencabutan hanya terjadi atas set bertanda tangan
     yang valid.
  3. melaporkan hasilnya di header config pull berikutnya:
     X-Cakra-Policyset-Version, X-Cakra-Usb-State, X-Cakra-Usb-Detail.

Keputusan produk (bisa dibalik di satu tempat): blokir USB dari panel tetap
berlaku walau PC dalam mode audit (audit_mode / audit_hosts). Lihat
PANEL_USB_BLOCK_IN_AUDIT_MODE di bawah, atau kunci config
usb_policy.block_in_audit_mode untuk satu PC.
==============================================================================
"""

import json
import os
import re
import socket
import sys

import agent_policy
from agent_policy import PolicyRejected, check_pubkey, key_fingerprint

from cakra_shipper import rsa_verify_sha256

try:
    from policy_engine import canonical_json, verify_policy_set
    HAS_VERIFY = True
except Exception:  # pragma: no cover - policy_engine ships with the agent
    HAS_VERIFY = False

    def verify_policy_set(policy_set, pubkey):
        return False

    def canonical_json(obj):
        return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")


def envelope_v2(ps):
    """CAKRA-71: sama dengan server dlp_device_policy.envelope_v2(). signature_v2
    menutup tenant, host, schema dan sidik kunci, bukan hanya {policies, version}."""
    return {"schema": ps.get("schema"), "version": ps.get("version"),
            "tenant": ps.get("tenant"), "host": ps.get("host"),
            "policies": ps.get("policies") or [], "key_sha256": ps.get("key_sha256")}


def verify_policy_set_v2(ps, pubkey):
    sig = ps.get("signature_v2") or ""
    if not sig or not isinstance(pubkey, dict):
        return False
    return rsa_verify_sha256(canonical_json(envelope_v2(ps)), sig, pubkey)

# --- Keputusan CAKRA-63 -------------------------------------------------------
# True: blokir USB dari panel adalah perintah admin dan berlaku juga di PC yang
# sedang mode audit (bawaan server, keputusan Admiral 2026-12-15).
# False: PC mode audit hanya melapor "none" dengan keterangan, USB tidak dikunci.
PANEL_USB_BLOCK_IN_AUDIT_MODE = True

SCHEMA = 1
MAX_POLICIES = 500
USB_STATES = ("blocked", "allowed", "none", "error")
DEVICE_ACTIONS = ("block_write", "allow")
_HOST_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def clean_host(raw):
    """Sama dengan X-Cakra-Host agent dan dlp_token_bind.clean_host server."""
    return _HOST_CHARS.sub("", str(raw or "").strip())[:64]


def canon_host(raw):
    """PC-01 == pc-01.corp.local (server dlp_token_bind.canon)."""
    return clean_host(raw).split(".")[0].upper()


def block_in_audit_mode(cfg):
    sect = (cfg or {}).get("usb_policy") or {}
    val = sect.get("block_in_audit_mode") if isinstance(sect, dict) else None
    return PANEL_USB_BLOCK_IN_AUDIT_MODE if not isinstance(val, bool) else val


def check_policies(policies, tenant):
    """Isi set: daftar kebijakan USB dari panel. Raise PolicyRejected."""
    if not isinstance(policies, list) or len(policies) > MAX_POLICIES:
        raise PolicyRejected("policies tidak valid")
    for p in policies:
        if not isinstance(p, dict) or not isinstance(p.get("policy_id"), str) \
                or not p["policy_id"]:
            raise PolicyRejected("kebijakan tanpa policy_id")
        if p.get("action") not in ("block", "allow"):
            raise PolicyRejected("aksi kebijakan %s tidak dikenal" % p["policy_id"][:40])
        prio = p.get("priority")
        if isinstance(prio, bool) or not isinstance(prio, int):
            raise PolicyRejected("priority kebijakan %s tidak valid" % p["policy_id"][:40])
        dc = p.get("device_control")
        if dc is not None:
            if not isinstance(dc, dict) or (
                    "removable" in dc and dc["removable"] not in DEVICE_ACTIONS):
                raise PolicyRejected("device_control %s tidak valid" % p["policy_id"][:40])
        scope = p.get("scope")
        if not isinstance(scope, dict) or scope.get("tenant") != tenant:
            raise PolicyRejected("kebijakan %s untuk tenant lain" % p["policy_id"][:40])
    return policies


def device_decision(policy_set):
    """'block_write' | 'allow' | 'none': kebijakan pertama menurut priority
    (angka kecil dulu) yang punya device_control.removable."""
    return device_decision_policy(policy_set)[0]


def device_decision_policy(policy_set):
    """(keputusan, policy_id) - CAKRA-78: event blokir USB menyebut kebijakannya."""
    if not policy_set:
        return "none", ""
    ordered = sorted(
        (p for p in (policy_set.get("policies") or []) if isinstance(p, dict)),
        key=lambda p: (int(p.get("priority") or 1000), str(p.get("policy_id") or "")))
    for p in ordered:
        act = (p.get("device_control") or {}).get("removable")
        if act in DEVICE_ACTIONS:
            return act, str(p.get("policy_id") or "")
    return "none", ""


class PolicySetStore:
    """Set kebijakan USB terakhir yang valid (state/policy_set.json)."""

    def __init__(self, state_dir, cfg, pin_fn=None, tenant_fn=None, log_fn=print,
                 host=None):
        self.path = os.path.join(state_dir, "policy_set.json")
        self.log = log_fn
        self.pin = str(cfg.get("policy_key_sha256") or "").strip().lower()
        self.pin_fn = pin_fn or (lambda: "")        # kunci kebijakan CAKRA-35
        self.tenant_fn = tenant_fn or (lambda: "")  # tenant kebijakan CAKRA-35
        self.host = canon_host(host or socket.gethostname())  # = X-Cakra-Host
        self.panel = agent_policy.panel_id(cfg.get("panel_url"))
        self.high = agent_policy.HighWater(state_dir, log_fn, name="policyset.highwater",
                                           reg_value="PolicySetHighWater")
        self.floor = self._own_floor(self.high.read())
        self.current = None        # set utuh yang sedang berlaku
        self.state = "none"        # none | applied | rejected
        self.error = ""
        self._load()

    # ------------------------------------------------------------------
    def _own_floor(self, floor):
        """Seperti agent_policy.PolicyStore: tanda versi hanya mengikat panel dan
        kunci asalnya (panel baru / pin baru = mulai bersih)."""
        if not floor:
            return {}
        if floor.get("panel") and floor["panel"] != self.panel:
            self.log("[usb-policy] tanda versi dari panel lain diabaikan")
            return {}
        if self.pin and floor.get("key_sha256") and floor["key_sha256"] != self.pin:
            self.log("[usb-policy] tanda versi dari kunci lain diabaikan (pin baru)")
            return {}
        return floor

    @property
    def version(self):
        return int(self.current["version"]) if self.current else 0

    def expected_pin(self):
        """Pin lokal, lalu kunci CAKRA-35, lalu kunci set sebelumnya / tanda versi.
        '' = belum ada kunci sama sekali (kunci pertama dipercaya, seperti CAKRA-35)."""
        for cand in (self.pin, str(self.pin_fn() or "").lower(),
                     (self.current or {}).get("key_sha256"), self.floor.get("key_sha256")):
            if cand:
                return str(cand).lower()
        return ""

    def expected_tenant(self, announced=""):
        for cand in ((self.current or {}).get("tenant"), self.floor.get("tenant"),
                     self.tenant_fn(), announced):
            if cand:
                return str(cand)
        return ""

    def _verify(self, ps, pinned, min_version, tenant):
        if not isinstance(ps, dict):
            raise PolicyRejected("policy_set bukan objek")
        if ps.get("schema", SCHEMA) != SCHEMA:
            raise PolicyRejected("skema policy_set tidak dikenal")
        if ps.get("alg", "RS256") != "RS256":
            raise PolicyRejected("algoritma tanda tangan tidak didukung")
        pub = ps.get("pubkey")
        if not isinstance(pub, dict) or not pub.get("n") or not pub.get("e"):
            raise PolicyRejected("policy_set tanpa kunci")
        fp = key_fingerprint(pub)
        if str(ps.get("key_sha256") or "").lower() != fp:
            raise PolicyRejected("sidik jari kunci tidak cocok")
        if pinned and fp != pinned:
            raise PolicyRejected("kunci panel berbeda dari kunci yang di-pin")
        check_pubkey(pub)
        version = ps.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PolicyRejected("versi policy_set tidak valid")
        if not ps.get("signature") or not HAS_VERIFY or not verify_policy_set(ps, pub):
            raise PolicyRejected("tanda tangan policy_set tidak valid")
        # CAKRA-71: wajib; tanpa ini tenant/host bisa diganti (set PC lain diputar ulang).
        if not verify_policy_set_v2(ps, pub):
            raise PolicyRejected("tanda tangan policy_set v2 tidak ada / tidak valid")
        if version < min_version:
            raise PolicyRejected("versi %d lebih lama dari %d" % (version, min_version))
        set_tenant = ps.get("tenant")
        if not isinstance(set_tenant, str) or not set_tenant:
            raise PolicyRejected("policy_set tanpa tenant")
        if tenant and set_tenant != tenant:
            raise PolicyRejected("tenant policy_set bukan tenant agen")
        host = ps.get("host")
        if host and canon_host(host) != self.host:
            raise PolicyRejected("policy_set untuk PC lain")
        check_policies(ps.get("policies"), set_tenant)
        for p in ps.get("policies") or []:
            scope_host = (p.get("scope") or {}).get("host")
            if scope_host and canon_host(scope_host) != self.host:
                raise PolicyRejected("kebijakan %s untuk PC lain" % str(p.get("policy_id"))[:40])
        return dict(ps, key_sha256=fp)

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except FileNotFoundError:
            return
        except Exception as e:
            self.log("[usb-policy] state/policy_set.json tidak terbaca: %s" % e)
            return
        try:
            self.current = self._verify(saved, self.pin or self.floor.get("key_sha256") or "",
                                        self.floor.get("version", 0),
                                        self.floor.get("tenant") or "")
            self.state = "applied"
        except PolicyRejected as e:
            self.log("[usb-policy] set tersimpan ditolak (%s)" % e)
            self.current = None

    def offer(self, ps, announced_tenant=""):
        """Set dari config pull. True bila versi baru diterima."""
        if ps is None:
            return False   # panel tanpa kebijakan USB / server lama: tetap seperti sekarang
        try:
            version = ps.get("version") if isinstance(ps, dict) else None
            if self.current and version == self.version:
                if self.state == "rejected":
                    self.state, self.error = "applied", ""
                return False
            new = self._verify(ps, self.expected_pin(),
                               max(self.version, self.floor.get("version", 0)),
                               self.expected_tenant(announced_tenant))
        except PolicyRejected as e:
            return self._reject(str(e))
        self._save(new)
        self.high.write(new["version"], new["tenant"], new["key_sha256"], self.panel)
        self.floor = {"version": new["version"], "tenant": new["tenant"],
                      "key_sha256": new["key_sha256"], "panel": self.panel}
        self.current, self.state, self.error = new, "applied", ""
        self.log("[usb-policy] set kebijakan USB versi %d diterima (%d kebijakan)"
                 % (new["version"], len(new.get("policies") or [])))
        return True

    def _reject(self, why):
        self.state, self.error = "rejected", why
        self.log("[usb-policy] DITOLAK: %s; tetap pakai %s" % (
            why, "versi %d" % self.version if self.current else "keadaan sekarang"))
        return False

    def _save(self, new):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(new, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self.log("[usb-policy] gagal menyimpan state/policy_set.json: %s" % e)

    def engine_config(self, base=None):
        """config["policy_engine"] dari set yang berlaku (doc langkah 2)."""
        out = dict(base or {})
        out.pop("policies", None)            # aturan lokal tanpa tanda tangan tidak dipakai
        out["allow_unsigned_local"] = False
        out["enabled"] = True
        out["signed_payload"] = self.current
        out["pubkey"] = dict(self.current["pubkey"])
        out["min_version"] = int(self.current["version"])
        return out


# ------------------------------------------------------------------------------
# Penerapan di perangkat
# ------------------------------------------------------------------------------
class NativeBackend:
    """Akses nyata ke Windows. Di test diganti objek palsu dengan metode sama."""

    def __init__(self):
        try:
            from native import usb_devices
            self._native = usb_devices
        except Exception:
            self._native = None
        try:
            from endpoint_vectors import UsbWriteProtect
            self._wp = UsbWriteProtect
        except Exception:
            self._wp = None

    def supported(self):
        return sys.platform == "win32"

    def devices(self):
        """Perangkat USB storage yang terpasang dan punya huruf drive."""
        out = []
        if self._native is not None:
            try:
                out = [d for d in self._native.enumerate_usb_devices() if d.get("letters")]
            except Exception:
                out = []
        if out or not self.supported():
            return out
        # tanpa modul wmi enumerasi native tidak memberi huruf drive: pakai
        # daftar volume lepas (GetDriveType / bus USB) dari kolektor visibility
        try:
            from endpoint_visibility import USBCollector
            for drive in USBCollector.list_removable():
                letter = drive.rstrip("\\/").rstrip(":")[-1:].upper()
                if letter:
                    out.append({"device_id": "volume:%s:" % letter,
                                "letters": ["%s:" % letter]})
        except Exception:
            pass
        return out

    def set_read_only(self, letter, on):
        if self._native is None:
            return {"status": "not_supported", "detail": "modul native tidak ada"}
        return self._native.set_disk_read_only(letter, on)

    def global_set(self, block):
        if self._wp is None:
            return {"status": "error", "detail": "UsbWriteProtect tidak ada"}
        return self._wp.set(block)

    def global_get(self):
        return self._wp.get() if self._wp is not None else None


class LinuxBackend:
    """CAKRA-65: blokir tulis USB di Linux (root). Kunci perangkat = nama disk
    (sdb), bukan huruf drive.

    global_set(True) memasang aturan udev (USB yang dicolok sesudahnya langsung
    read-only, udisks memasangnya ro) DAN membuat USB yang sedang terpasang
    read-only + remount ro, karena berbeda dengan registry Windows aturan udev
    tidak menyentuh perangkat yang sudah ada. global_set(False) menghapus aturan
    dan mengembalikan USB terpasang ke rw."""

    global_name = "udev USB read-only"
    global_short = "udev"

    def __init__(self, plat=None):
        if plat is None:
            import cakra_platform as plat
        self.p = plat

    def supported(self):
        return self.p.IS_LINUX and self.p.is_root()

    def unsupported_reason(self):
        if not self.p.IS_LINUX:
            return "bukan Linux: blokir USB tidak bisa diterapkan"
        return "agen Linux tidak berjalan sebagai root: blokir USB tidak bisa diterapkan"

    @staticmethod
    def key(raw):
        return os.path.basename(str(raw).rstrip("/"))

    def devices(self):
        return [{"device_id": "usb:%s" % d["name"], "letters": [d["name"]]}
                for d in self.p.usb_disks()]

    def set_read_only(self, disk, on):
        return self.p.set_disk_read_only(self.key(disk), on)

    def global_set(self, block):
        res = self.p.install_udev_rule(bool(block))
        if res.get("status") != "ok":
            return res
        notes, failed = [res.get("detail") or ""], []
        for d in self.p.usb_disks():
            r = self.p.set_disk_read_only(d["name"], bool(block)) or {}
            if r.get("status") != "ok":
                failed.append("%s %s" % (d["name"], r.get("detail")))
            else:
                notes.append("%s %s" % (d["name"], "ro" if block else "rw"))
        if failed and block:
            notes.append("gagal: %s" % "; ".join(failed))
        return {"status": "ok", "detail": "; ".join(n for n in notes if n)[:200]}

    def global_get(self):
        """True hanya bila aturan udev ada DAN setiap USB terpasang read-only,
        supaya tick berikutnya memasang ulang bila ada yang dibuat rw lagi."""
        if not self.p.udev_rule_installed():
            return False
        return all(d.get("ro") for d in self.p.usb_disks())


class MacBackend:
    """CAKRA-86: blokir tulis USB di macOS (root). Kunci perangkat = volume
    (disk4s1), karena read-only di macOS berlaku per volume ter-mount.

    Tanpa MDM / entitlement Endpoint Security tidak ada cara resmi menolak
    tulis sebelum terjadi, dan tidak ada aturan seperti udev. Yang dilakukan:
      - global_set(True): volume USB yang ter-mount di-remount read-only
        (cakra_platform.mac_set_volume_read_only) dan pengawas /Volumes
        dinyalakan: tiap POLL_SECONDS detik isi /Volumes dibandingkan, volume
        baru langsung dibuat read-only. Jeda antara USB dicolok dan read-only
        = sampai POLL_SECONDS (plus waktu remount).
      - global_get(): True hanya bila pengawas jalan DAN semua volume USB
        read-only, jadi tick agen memasang ulang bila pengguna (admin) me-mount
        ulang rw lewat Disk Utility.
      - global_set(False): pengawas berhenti; hanya volume yang dibuat
        read-only oleh agen yang dikembalikan (NTFS yang memang read-only di
        macOS tidak disentuh). Daftar itu disimpan di state/usb_macos.json."""

    global_name = "remount read-only USB macOS"
    global_short = "macOS"
    POLL_SECONDS = 2.0

    def __init__(self, plat=None, poll_seconds=None, start_thread=True):
        if plat is None:
            import cakra_platform as plat
        self.p = plat
        self.poll = float(poll_seconds or self.POLL_SECONDS)
        self.start_thread = start_thread
        self.made_ro = []
        self.state_path = None
        self.log = print
        self.watching = False
        self._thread = None
        self._stop = None
        import threading
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    def bind_state(self, state_dir, log_fn=None):
        """Dipanggil UsbEnforcer: tempat daftar volume yang dibuat read-only."""
        self.state_path = os.path.join(state_dir, "usb_macos.json")
        if log_fn:
            self.log = log_fn
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                self.made_ro = [str(x) for x in (json.load(f).get("made_ro") or [])]
        except Exception:
            self.made_ro = []

    def _save(self):
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"made_ro": self.made_ro}, f)
            os.replace(tmp, self.state_path)
        except Exception as e:
            self.log("[usb-policy] gagal menyimpan state/usb_macos.json: %s" % e)

    def supported(self):
        return self.p.IS_MAC and self.p.is_root()

    def unsupported_reason(self):
        if not self.p.IS_MAC:
            return "bukan macOS: blokir USB tidak bisa diterapkan"
        return "agen macOS tidak berjalan sebagai root: blokir USB tidak bisa diterapkan"

    @staticmethod
    def key(raw):
        return os.path.basename(str(raw).rstrip("/"))

    def devices(self):
        return [{"device_id": "usb:%s" % d["name"], "letters": list(d.get("volumes") or [])}
                for d in self.p.mac_usb_disks()]

    def set_read_only(self, vol, on):
        vol = self.key(vol)
        with self._lock:
            res = self.p.mac_set_volume_read_only(vol, bool(on)) or {}
            if on and res.get("status") == "ok" and res.get("changed") \
                    and vol not in self.made_ro:
                self.made_ro.append(vol)
                self._save()
            elif not on and vol in self.made_ro:
                self.made_ro.remove(vol)
                self._save()
            return res

    # ------------------------------------------------------------------
    def _volumes(self):
        try:
            self.p.mac_forget_cache()
        except Exception:
            pass
        return self.p.mac_removable_volumes()

    def apply_all(self):
        """Semua volume USB ter-mount -> read-only. (catatan, gagal)."""
        notes, failed = [], []
        with self._lock:
            vols = self._volumes()
            present = {v["volume"] for v in vols}
            # volume yang sudah dicabut: id diskN dipakai ulang macOS untuk USB lain
            kept = [v for v in self.made_ro if v in present]
            if kept != self.made_ro:
                self.made_ro = kept
                self._save()
            for v in vols:
                if v.get("ro"):
                    continue
                r = self.set_read_only(v["volume"], True) or {}
                if r.get("status") == "ok":
                    notes.append("%s ro" % v["volume"])
                else:
                    failed.append("%s %s" % (v["volume"], r.get("detail")))
        return notes, failed

    def _watch_loop(self, stop):
        seen = set(self.p.mac_volume_mounts())
        while not stop.wait(self.poll):
            try:
                cur = set(self.p.mac_volume_mounts())
                if cur - seen:
                    notes, failed = self.apply_all()
                    if notes or failed:
                        self.log("[usb-policy] USB baru di macOS: %s" % "; ".join(
                            notes + ["gagal " + f for f in failed])[:300])
                seen = cur
            except Exception as e:  # pengawas tidak boleh mati diam-diam
                self.log("[usb-policy] pengawas /Volumes: %s" % e)

    def _start_watch(self):
        if self.watching:
            return
        self.watching = True
        if not self.start_thread:
            return
        import threading
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._watch_loop, args=(self._stop,),
                                        name="cakra-usb-macos", daemon=True)
        self._thread.start()

    def _stop_watch(self):
        self.watching = False
        if self._stop is not None:
            self._stop.set()
        self._thread = self._stop = None

    def global_set(self, block):
        if block:
            self._start_watch()
            notes, failed = self.apply_all()
            notes.insert(0, "pengawas /Volumes %gs" % self.poll)
            if failed:
                notes.append("gagal: %s" % "; ".join(failed))
            return {"status": "ok", "detail": "; ".join(notes)[:200]}
        self._stop_watch()
        notes = []
        with self._lock:
            for vol in list(self.made_ro):
                r = self.p.mac_set_volume_read_only(vol, False) or {}
                notes.append("%s %s" % (vol, "rw" if r.get("changed") else "-"))
            self.made_ro = []
            self._save()
        return {"status": "ok", "detail": ("read-only dicabut " + ", ".join(notes))[:200]
                if notes else "pengawas /Volumes berhenti"}

    def global_get(self):
        if not self.watching or (self._thread is not None and not self._thread.is_alive()):
            return False
        return all(v.get("ro") for v in self._volumes())


def default_backend():
    """Windows: NativeBackend (registry + IOCTL). Linux: LinuxBackend (udev +
    blockdev). macOS: MacBackend (remount read-only + pengawas /Volumes).
    Lainnya: NativeBackend yang melaporkan tidak didukung."""
    if sys.platform.startswith("linux"):
        return LinuxBackend()
    if sys.platform == "darwin":
        return MacBackend()
    return NativeBackend()


class UsbEnforcer:
    """Menerapkan keputusan block_write / allow / none, idempoten.

    State sendiri di state/usb_policy.json: huruf drive yang dibuat read-only
    oleh modul ini dan apakah registry WriteProtect dipasang oleh kebijakan
    panel. Pencabutan hanya menyentuh yang tercatat di sini.
    """

    def __init__(self, state_dir, backend=None, log_fn=print):
        self.path = os.path.join(state_dir, "usb_policy.json")
        self.backend = backend or default_backend()
        self.log = log_fn
        bind = getattr(self.backend, "bind_state", None)
        if callable(bind):          # CAKRA-86: MacBackend menyimpan volume miliknya
            bind(state_dir, log_fn)
        self.state = "none"
        self.detail = ""
        self.own = self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            return {"read_only": [str(x) for x in d.get("read_only") or []],
                    "global": bool(d.get("global"))}
        except Exception:
            return {"read_only": [], "global": False}

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.own, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self.log("[usb-policy] gagal menyimpan state/usb_policy.json: %s" % e)

    def apply(self, decision, native_usb=False, audit=False, block_in_audit=True):
        """Kembalikan (usb_state, detail)."""
        if decision == "block_write" and audit and not block_in_audit:
            self._lift()
            return self._set("none", "mode audit: blokir USB panel tidak diterapkan")
        if decision == "block_write":
            return self._block(native_usb)
        lifted = self._lift()
        if decision == "allow":
            return self._set("allowed", "USB diizinkan panel" + lifted)
        return self._set("none", "tanpa kebijakan USB" + lifted)

    def _set(self, state, detail):
        self.state, self.detail = state, detail
        return state, detail

    @staticmethod
    def _letter(raw):
        return "%s:" % str(raw).rstrip("\\/").rstrip(":")[-1:].upper()

    def _gname(self):
        return getattr(self.backend, "global_name", "registry WriteProtect")

    def _key(self, raw):
        """Huruf drive di Windows, nama disk di Linux (backend.key)."""
        fn = getattr(self.backend, "key", None)
        return fn(raw) if fn else self._letter(raw)

    def _block(self, native_usb):
        """Registry WriteProtect untuk semua USB yang dicolok sesudahnya, plus
        (features.native_usb = on) read-only per perangkat yang sudah terpasang:
        registry hanya berlaku saat volume di-mount."""
        if not self.backend.supported():
            why = getattr(self.backend, "unsupported_reason", None)
            return self._set("error", why() if why else
                             "bukan Windows: blokir USB tidak bisa diterapkan")
        done, failed, notes = [], [], []
        if native_usb:
            devices = self.backend.devices()
            present = set()
            for dev in devices:
                for raw in dev.get("letters") or []:
                    letter = self._key(raw)
                    present.add(letter)
                    if letter in self.own["read_only"]:
                        done.append(letter)
                        continue
                    res = self.backend.set_read_only(letter, True) or {}
                    if res.get("status") == "ok":
                        done.append(letter)
                        self.own["read_only"].append(letter)
                    else:
                        failed.append("%s %s" % (letter, res.get("detail") or res.get("status")))
            # USB yang dicabut: Windows melupakan atribut non-persisten
            self.own["read_only"] = [l for l in self.own["read_only"] if l in present]
        current = self.backend.global_get()
        if self.own["global"] and current is True:
            pass
        elif current is True:
            notes.append("%s sudah aktif dari luar agen" % self._gname())
        else:
            res = self.backend.global_set(True) or {}
            if res.get("status") == "ok":
                self.own["global"] = True
            else:
                failed.append("%s: %s" % (getattr(self.backend, "global_short", "registry"),
                                          res.get("detail") or res.get("status")))
        self._save()
        if not done and not self.own["global"] and current is not True:
            return self._set("error", ("blokir USB gagal: %s" % "; ".join(failed))[:200])
        parts = []
        if self.own["global"]:
            parts.append(self._gname())
        if done:
            parts.append("native read_only %s" % ",".join(done))
        parts += notes
        if failed:
            parts.append("gagal: %s" % "; ".join(failed))
        return self._set("blocked", "; ".join(parts)[:200])

    def _lift(self):
        """Cabut hanya yang dipasang modul ini. Teks tambahan untuk detail."""
        notes = []
        if self.own["read_only"]:
            if self.backend.supported():
                for letter in self.own["read_only"]:
                    # gagal = perangkat sudah dicabut; atribut non-persisten ikut hilang
                    self.backend.set_read_only(letter, False)
            notes.append("read_only %s dicabut" % ",".join(self.own["read_only"]))
            self.own["read_only"] = []
        if self.own["global"]:
            res = self.backend.global_set(False) or {}
            if res.get("status") == "ok":
                self.own["global"] = False
                notes.append("%s dicabut" % self._gname())
            else:
                notes.append("registry gagal dicabut: %s" % res.get("detail"))
        self._save()
        return ("; " + "; ".join(notes)) if notes else ""


class UsbPolicyManager:
    """Penghubung PolicySetStore + UsbEnforcer untuk dlp_agent.DLPAgent."""

    def __init__(self, state_dir, cfg, pin_fn=None, tenant_fn=None, backend=None,
                 log_fn=print):
        self.log = log_fn
        self.enabled = bool(cfg.get("policy_set_enabled", True))
        self.store = PolicySetStore(state_dir, cfg, pin_fn, tenant_fn, log_fn)
        self.enforcer = UsbEnforcer(state_dir, backend, log_fn)

    def decision(self):
        return device_decision(self.store.current) if self.enabled else "none"

    def decision_policy_id(self):
        """policy_id kebijakan yang memutuskan kontrol USB ('' bila tidak ada)."""
        return device_decision_policy(self.store.current)[1] if self.enabled else ""

    def offer(self, ps, announced_tenant=""):
        if not self.enabled:
            return False
        return self.store.offer(ps, announced_tenant)

    def enforce(self, cfg, audit=False):
        """Terapkan set yang berlaku. Tanpa set dari panel sama sekali tidak
        ada yang disentuh (state 'none')."""
        if not self.enabled:
            return self.enforcer._set("none", "policy_set_enabled=false di PC ini")
        if self.store.current is None:
            return self.enforcer._set("none", "belum ada set kebijakan USB dari panel")
        native = str((cfg.get("features") or {}).get("native_usb") or "off") == "on"
        try:
            return self.enforcer.apply(self.decision(), native_usb=native, audit=audit,
                                       block_in_audit=block_in_audit_mode(cfg))
        except Exception as e:  # tidak pernah menjatuhkan loop agent
            self.log("[usb-policy] penerapan gagal: %s" % e)
            return self.enforcer._set("error", ("penerapan gagal: %s" % e)[:200])

    def headers(self):
        st = self.enforcer.state if self.enforcer.state in USB_STATES else "error"
        detail = self.enforcer.detail
        if self.store.state == "rejected" and self.store.error:
            detail = ("set ditolak: %s; %s" % (self.store.error, detail)).strip("; ")
        detail = re.sub(r"[^\x20-\x7e]", "?", detail)[:200]
        out = {"X-Cakra-Policyset-Version": str(self.store.version), "X-Cakra-Usb-State": st}
        if detail:
            out["X-Cakra-Usb-Detail"] = detail
        return out
