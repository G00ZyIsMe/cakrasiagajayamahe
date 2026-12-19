#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 WRAPPER WINDOWS SERVICE UNTUK DLP AGENT
==============================================================================
Membuat agent berjalan sebagai service background di endpoint Windows:
auto-start saat boot, tanpa perlu ada user login, dan tetap melapor ke panel
Cakra bila `panel_url` diisi di dlp_config.json.

PRASYARAT:
    pip install pywin32

CARA PAKAI (Command Prompt sebagai Administrator):
    python dlp_service_windows.py install            -> daftarkan service
    python dlp_service_windows.py start              -> jalankan service
    python dlp_service_windows.py stop               -> hentikan
    python dlp_service_windows.py remove             -> hapus service (CAKRA-66: hanya
                                                        dengan env CAKRA_UNINSTALL_CODE)
    python dlp_service_windows.py --startup=auto install   -> auto-start saat boot

Service menjalankan DLPAgent.run_daemon(): sync config/playbook dari server,
pindai vektor endpoint (clipboard/USB/print/cloud/network/local) secara
periodik, dan flush antrean offline. Untuk perilaku lama (hanya watchdog
folder), jalankan `python dlp_agent.py --watch` secara manual.

CATATAN: service berjalan sebagai LocalSystem. Clipboard per-user tidak
tersedia dari sesi SYSTEM; jalankan task "CakraDlpAgentUser" di sesi user
untuk vektor clipboard, atau gunakan Scheduled Task saat logon.
==============================================================================
"""

import os
import sys
import threading

import servicemanager
import win32event
import win32service
import win32serviceutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dlp_agent import DLPAgent, _log_crash, _log_start  # noqa: E402


class DLPAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "DLPAgentService"
    _svc_display_name_ = "DLP Agent - Data Loss Prevention Monitor"
    _svc_description_ = ("Memantau folder dan vektor endpoint yang dikonfigurasi di "
                         "dlp_config.json, mengklasifikasi data, menerapkan kebijakan DLP, "
                         "dan melaporkan event ke panel Cakra.")

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_win32 = win32event.CreateEvent(None, 0, 0, None)
        self.stop_event = threading.Event()
        self.agent = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_win32)
        self.stop_event.set()
        if self.agent:
            self.agent.close()

    def SvcDoRun(self):
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, "")
        )
        base = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(base, "dlp_config.json")
        os.chdir(base)  # path relatif di config (scan_paths/state) resolve ke folder agent
        _log_start(config_path)  # CAKRA-75: log yang sama dengan task, ditampilkan installer
        try:
            self.agent = DLPAgent(config_path=config_path)
        except Exception as e:
            _log_crash(config_path, e)
            raise
        try:
            interval = int(os.environ.get("CAKRA_DLP_INTERVAL", "60"))
            refresh = int(os.environ.get("CAKRA_DLP_CONFIG_REFRESH", "300"))
            prevent = os.environ.get("CAKRA_DLP_PREVENT", "0").strip().lower() in (
                "1", "true", "yes", "on")
            if self.agent.shipper:
                self.agent.apply_server_config()
            self.agent.run_daemon(interval=interval,
                                  config_refresh=refresh,
                                  stop_event=self.stop_event,
                                  apply_prevent=prevent,
                                  vectors=self.agent.config.get("daemon_vectors"))
        except Exception as e:
            _log_crash(config_path, e)
            servicemanager.LogErrorMsg(f"DLPAgentService berhenti karena error: {e}")
        finally:
            try:
                self.agent.close()
            except Exception:
                pass


def _remove_allowed(argv):
    """CAKRA-66: `remove` hanya dengan kode uninstall dari panel (env
    CAKRA_UNINSTALL_CODE), diperiksa uninstall_guard seperti installer."""
    if "remove" not in [a.lower() for a in argv[1:]]:
        return True
    try:
        import uninstall_guard
    except Exception as e:
        print("[uninstall] pemeriksa kode tidak ada (%s); service tidak dihapus" % e)
        return False
    cfg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dlp_config.json")
    rc, msg = uninstall_guard.verify([cfg], os.environ.get("CAKRA_UNINSTALL_CODE", ""),
                                     os.environ.get("USERNAME", ""))
    print("[uninstall] %s" % msg)
    if rc != uninstall_guard.EXIT_OK:
        print("Service tidak dihapus. Minta kode uninstall ke admin panel "
              "(Pengaturan > Koneksi), lalu: set CAKRA_UNINSTALL_CODE=<kode>")
        return False
    return True


if __name__ == "__main__":
    if not _remove_allowed(sys.argv):
        sys.exit(3)
    win32serviceutil.HandleCommandLine(DLPAgentService)
