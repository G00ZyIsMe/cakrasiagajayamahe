#!/usr/bin/env python3
"""What the employee sees of remote assist: the consent dialog, the bar shown
during a session, and operator chat.

Rule for this file: the answer is yes only after a mouse click on the accept
button (mode "ask") or, in mode "direct", once the bar is on screen. In both
modes yes is given only after the bar is really visible. Everything else
(timeout, closed window, no desktop, no tkinter, any exception) answers no.
Which mode applies is decided by the server for each session; nothing here or
in the config can turn the dialog off.

Tk runs in the main thread and the socket in a worker thread (see run()), so an
open dialog never holds up the heartbeat. The public methods may be called from
any thread.
"""
from __future__ import annotations

import logging
import os
import queue
import threading
import time
import unicodedata

_LOG = logging.getLogger("cakra.remote")

ARM_SECONDS = 1.0     # accept stays disabled so a click meant for another window cannot hit it
UI_STALL_SECONDS = 10.0
BAR_VISIBLE_SECONDS = 5.0   # the bar must be visible within this, or the session is declined
NOTICE_SECONDS = 20         # the direct-mode notice closes itself after this
TICK_MS = 100
BG, FG, RED = "#121826", "#ffffff", "#b91c1c"


def clean(text, limit: int) -> str:
    """Operator-supplied text without control, newline or bidi characters."""
    out = "".join(" " if unicodedata.category(c)[0] == "C" else c for c in str(text or ""))
    out = " ".join(out.split())
    return out if len(out) <= limit else out[:limit - 3] + "..."


def minutes(seconds: float) -> str:
    return "%d menit" % max(1, round(seconds / 60))


class _Once:
    """First answer wins; later ones (a second click, a late error) are ignored."""

    def __init__(self, fn):
        self._fn, self._lock = fn, threading.Lock()

    def __call__(self, *args) -> None:
        with self._lock:
            fn, self._fn = self._fn, None
        if fn:
            fn(*args)


class NoUi:
    """No way to ask the employee, so every request is declined."""

    def __init__(self, why: str):
        self.why = why

    def ask(self, key, info, seconds, answer, on_end) -> None:
        answer(False, self.why)

    def show(self, key, info, seconds, answer, on_end) -> None:
        answer(False, self.why)

    def cancel(self, key) -> None:
        pass

    hide = cancel

    def indicator_ok(self, key) -> bool:
        return False

    def set_left(self, key, seconds) -> None:
        pass

    def chat(self, key, actor, text, done) -> None:
        done(False)

    def run(self, worker) -> None:
        worker()


class TkUi:
    def __init__(self):
        import tkinter
        self.tk = tkinter
        self.root = tkinter.Tk()
        self.root.withdraw()
        self.root.report_callback_exception = self._callback_error
        self._jobs: queue.Queue = queue.Queue()
        self._dialogs: dict = {}     # key -> finish(yes, why)
        self._bars: dict = {}        # key -> {"win", "label", "end_at", "seen", "actor", "end"}
        self._chats: dict = {}       # key -> {"win", "box"}
        self._beat = time.monotonic()
        self._dead = False

    # ── any thread ──────────────────────────────────────────────────────────
    def ask(self, key, info: dict, seconds: float, answer, on_end) -> None:
        once = _Once(answer)
        if self._dead:
            once(False, "jendela dialog tidak tersedia")
            return
        end_at = time.monotonic() + seconds
        self._post(lambda: self._open_dialog(key, info, end_at, once, on_end),
                   lambda exc: once(False, "dialog gagal: %s" % exc))

    def show(self, key, info: dict, seconds: float, answer, on_end) -> None:
        """Direct mode: no question, the bar goes up at once. The answer is yes only
        when it is visible; the notice for the employee follows."""
        once = _Once(answer)
        if self._dead:
            once(False, "jendela tidak tersedia")
            return
        end_at = time.monotonic() + min(float(seconds), BAR_VISIBLE_SECONDS)

        def start() -> None:
            try:
                self._open_bar(key, dict(info, mode="direct"), on_end)
            except Exception as exc:
                self._close_bar(key)
                once(False, "indikator gagal: %s" % exc)
                return

            def shown(ok: bool) -> None:
                if ok:
                    once(True, "indikator tampil")
                    try:
                        self._open_notice(key, info)
                    except Exception as exc:  # the bar is what counts
                        _LOG.warning("notice failed: %s", exc)
                else:
                    self._close_bar(key)
                    once(False, "indikator tidak tampil")
            self._when_visible(key, end_at, shown)
        self._post(start, lambda exc: once(False, "indikator gagal: %s" % exc))

    def cancel(self, key) -> None:
        self._post(lambda: self._dialogs[key](False, "dibatalkan") if key in self._dialogs else None)

    def hide(self, key) -> None:
        self._post(lambda: self._close_bar(key))

    def indicator_ok(self, key) -> bool:
        bar = self._bars.get(key)
        now = time.monotonic()
        return bool(bar) and bar.get("visible") is True and not self._dead \
            and now - self._beat < UI_STALL_SECONDS and now - bar["seen"] < UI_STALL_SECONDS

    def set_left(self, key, seconds: float) -> None:
        bar = self._bars.get(key)
        if bar:
            bar["end_at"] = time.monotonic() + seconds

    def chat(self, key, actor: str, text: str, done) -> None:
        once = _Once(done)
        if self._dead:
            once(False)
            return

        def show():
            self._show_chat(key, actor, text)
            once(True)
        self._post(show, lambda exc: once(False))

    # ── main thread ─────────────────────────────────────────────────────────
    def run(self, worker) -> None:
        """Run `worker` in a thread and the windows here, until worker returns."""
        thread = threading.Thread(target=worker, name="remote-socket", daemon=True)
        thread.start()

        def watch():
            if thread.is_alive():
                self.root.after(300, watch)
            else:
                self.root.quit()
        self._tick()
        watch()
        try:
            self.root.mainloop()
        finally:
            self._dead = True

    def _post(self, fn, on_error=None) -> None:
        self._jobs.put((fn, on_error))

    def _callback_error(self, kind, exc, tb) -> None:
        _LOG.error("ui error: %s: %s", kind.__name__, exc)

    def _tick(self) -> None:
        try:
            self._beat = time.monotonic()
            for key in list(self._bars):
                self._refresh_bar(key)
            while True:
                try:
                    fn, on_error = self._jobs.get_nowait()
                except queue.Empty:
                    break
                try:
                    fn()
                except Exception as exc:
                    _LOG.warning("ui job failed: %s", exc)
                    if on_error:
                        on_error(exc)
        finally:
            self.root.after(TICK_MS, self._tick)

    def _window(self, title: str):
        win = self.tk.Toplevel(self.root, bg=BG)
        win.withdraw()  # shown by _place()
        win.title(title)
        win.resizable(False, False)
        win.attributes("-topmost", True)
        return win

    def _place(self, win, top: int) -> None:
        """Centre the finished window `top` pixels from the top and show it."""
        win.update_idletasks()
        win.geometry("+%d+%d" % (max(0, (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2), top))
        win.deiconify()
        win.lift()

    def _label(self, parent, text="", **kw):
        kw = {"bg": BG, "fg": FG, "font": ("Segoe UI", 10), "justify": "left",
              "anchor": "w", "wraplength": 500, **kw}
        return self.tk.Label(parent, text=text, **kw)

    def _open_dialog(self, key, info: dict, end_at: float, answer, on_end) -> None:
        win = self._window("Cakra Siaga - Permintaan Remote Assist")

        def finish(yes: bool, why: str) -> None:
            if self._dialogs.pop(key, None) is None:
                return
            try:
                win.destroy()
            except self.tk.TclError:
                pass
            answer(yes, why)
        self._dialogs[key] = finish

        def accept() -> None:
            if time.monotonic() >= end_at or key in self._bars:
                if key not in self._bars:
                    finish(False, "waktu habis")
                return
            try:
                self._open_bar(key, info, on_end)
            except Exception as exc:
                self._close_bar(key)
                finish(False, "indikator gagal: %s" % exc)
                return
            # yes only once the bar can be seen; the dialog stays until then
            self._when_visible(key, min(end_at, time.monotonic() + BAR_VISIBLE_SECONDS),
                               lambda ok: finish(True, "diklik") if ok
                               else (self._close_bar(key), finish(False, "indikator tidak tampil")))

        try:
            # Buttons first: a long text can never push them off the window.
            row = self.tk.Frame(win, bg=BG)
            row.pack(side="bottom", fill="x", padx=20, pady=(6, 16))
            no = self.tk.Button(row, text="Tolak", width=12, default="active",
                                command=lambda: finish(False, "ditolak"))
            no.pack(side="right")
            # Mouse only: keys typed for another window must not be able to accept.
            yes = self.tk.Button(row, text="Setujui", width=12, takefocus=0, state="disabled",
                                 command=accept)
            yes.pack(side="right", padx=(0, 10))
            timer = self._label(win, font=("Segoe UI", 10, "bold"))
            timer.pack(side="bottom", fill="x", padx=20)
            actor = clean(info.get("actor"), 80) or "(tidak diketahui)"
            self._label(win, "Operator %s meminta melihat komputer ini." % actor,
                        font=("Segoe UI", 11, "bold")).pack(fill="x", padx=20, pady=(16, 8))
            self._label(win, "Alasan: " + (clean(info.get("purpose"), 300) or "(tidak diisi)")
                        ).pack(fill="x", padx=20)
            self._label(win, "Lama: paling lama %s. Operator dapat memperpanjang satu kali."
                        % minutes(info.get("session_seconds") or 600)
                        ).pack(fill="x", padx=20, pady=(8, 0))
            self._label(win, "Yang dapat dilihat operator: isi semua layar (gambar dan tampilan "
                             "langsung), daftar program yang berjalan, dan daftar koneksi jaringan. "
                             "Operator juga dapat mengirim pesan.\n\n"
                             "Tampilan langsung dan gambar layar direkam dan disimpan di "
                             "server untuk audit.\n\n"
                             "Yang tidak dapat dilakukan: mengetik, menggerakkan mouse, menjalankan "
                             "perintah, atau mengambil file.\n\n"
                             "Anda dapat mengakhiri sesi kapan saja. Menutup jendela ini berarti "
                             "menolak.").pack(fill="x", padx=20, pady=8)
            win.protocol("WM_DELETE_WINDOW", lambda: finish(False, "ditutup"))
            win.bind("<Escape>", lambda _e: finish(False, "ditutup"))
            win.bind("<Return>", lambda _e: finish(False, "ditolak"))
            win.bind("<Destroy>", lambda e: finish(False, "ditutup") if e.widget is win else None)

            def count() -> None:
                if key not in self._dialogs:
                    return
                left = end_at - time.monotonic()
                if left <= 0:
                    finish(False, "waktu habis")
                    return
                timer.config(text="Waktu tersisa: %d detik" % (int(left) + 1))
                win.after(250, count)
            count()
            win.after(int(ARM_SECONDS * 1000), lambda: yes.config(state="normal"))
            self._place(win, 100)
            no.focus_set()
        except Exception as exc:
            finish(False, "dialog gagal: %s" % exc)

    def _when_visible(self, key, end_at: float, done) -> None:
        """done(True) as soon as the bar of `key` is mapped and viewable,
        done(False) at end_at or when the bar is gone."""
        def check() -> None:
            bar = self._bars.get(key)
            if not bar:
                done(False)
                return
            self._refresh_bar(key)
            if bar.get("visible"):
                done(True)
            elif time.monotonic() >= end_at:
                done(False)
            else:
                self.root.after(50, check)
        check()

    def _open_notice(self, key, info: dict) -> None:
        """Direct mode: tells the employee who looks and why. Closes itself."""
        win = self._window("Cakra Siaga - Akses remote langsung")
        actor = clean(info.get("actor"), 80) or "(tidak diketahui)"
        self._label(win, "Operator %s sedang melihat komputer ini." % actor,
                    font=("Segoe UI", 11, "bold")).pack(fill="x", padx=20, pady=(16, 8))
        self._label(win, "Alasan: " + (clean(info.get("purpose"), 300) or "(tidak diisi)")
                    ).pack(fill="x", padx=20)
        self._label(win, "Akses ini diatur oleh admin untuk peran operator tersebut, jadi tidak "
                         "ditanyakan dulu. Yang dapat dilihat: isi layar, daftar program dan "
                         "koneksi jaringan. Operator tidak dapat mengetik, menggerakkan mouse "
                         "atau mengambil file. Tampilan langsung dan gambar layar direkam dan "
                         "disimpan di server untuk audit.\n\nSelama sesi berjalan, bar merah tetap tampil. "
                         "Tekan \"Akhiri sesi\" di bar itu untuk menghentikannya kapan saja."
                    ).pack(fill="x", padx=20, pady=8)
        self.tk.Button(win, text="Mengerti", width=12, command=win.destroy).pack(pady=(4, 14))
        self._place(win, 60)
        win.after(NOTICE_SECONDS * 1000, lambda: win.winfo_exists() and win.destroy())
        bar = self._bars.get(key)
        if bar:
            bar["notice"] = win

    def _open_bar(self, key, info: dict, on_end) -> None:
        win = self.tk.Toplevel(self.root, bg=RED)
        bar = {"win": win, "label": None, "actor": clean(info.get("actor"), 40),
               "end_at": time.monotonic() + float(info.get("session_seconds") or 600),
               "seen": time.monotonic(), "visible": False,
               "direct": info.get("mode") == "direct"}

        def end() -> None:  # the button, or the bar was closed some other way
            if key in self._bars:
                self._close_bar(key)
                on_end()
        win.overrideredirect(True)  # no minimise or close box
        win.attributes("-topmost", True)
        bar["label"] = self.tk.Label(win, bg=RED, fg=FG, font=("Segoe UI", 10, "bold"))
        bar["label"].pack(side="left", padx=(12, 8), pady=6)
        self.tk.Button(win, text="Akhiri sesi", takefocus=0, command=end).pack(
            side="left", padx=(0, 10), pady=6)
        win.protocol("WM_DELETE_WINDOW", end)
        win.bind("<Destroy>", lambda e: end() if e.widget is win else None)
        grab = {}
        bar["label"].bind("<Button-1>", lambda e: grab.update(x=e.x, y=e.y))
        bar["label"].bind("<B1-Motion>", lambda e: win.geometry(
            "+%d+%d" % (e.x_root - grab.get("x", 0), max(0, e.y_root - grab.get("y", 0)))))
        self._bars[key] = bar
        self._refresh_bar(key)
        win.update_idletasks()
        win.geometry("+%d+%d" % (max(0, (win.winfo_screenwidth() - win.winfo_reqwidth()) // 2),
                                 44 * (len(self._bars) - 1)))

    def _refresh_bar(self, key) -> None:
        bar, now = self._bars[key], time.monotonic()
        left = max(0, int(bar["end_at"] - now))
        what = "Akses langsung" if bar.get("direct") else "Remote Assist aktif"
        text = "● %s: %s dapat melihat layar Anda (%d:%02d)" % (
            what, bar["actor"], left // 60, left % 60)
        win = bar["win"]
        try:
            if bar.get("text") != text:  # once per second: also put it back on top
                bar["text"] = text
                bar["label"].config(text=text)
                if win.state() != "normal":
                    win.deiconify()
                win.attributes("-topmost", True)
                win.lift()
            if win.winfo_viewable():
                bar["seen"] = now
                bar["visible"] = True
        except self.tk.TclError as exc:  # indicator_ok() turns false and ends the session
            _LOG.warning("indicator refresh failed: %s", exc)

    def _close_bar(self, key) -> None:
        for store in (self._bars, self._chats):
            item = store.pop(key, None)
            if item:
                for win in (item.get("notice"), item["win"]):
                    try:
                        if win is not None:
                            win.destroy()
                    except self.tk.TclError:
                        pass

    def _show_chat(self, key, actor: str, text: str) -> None:
        if key not in self._bars:
            raise RuntimeError("sesi sudah berakhir")
        chat = self._chats.get(key)
        if not chat:
            win = self._window("Cakra Siaga - Pesan operator")
            self._label(win, "Pesan dari operator %s (hanya dapat dibaca):" % clean(actor, 80)
                        ).pack(fill="x", padx=14, pady=(12, 4))
            box = self.tk.Text(win, width=60, height=10, wrap="word", font=("Segoe UI", 10))
            box.pack(padx=14)
            self.tk.Button(win, text="Tutup", width=12, command=win.destroy).pack(pady=10)
            chat = self._chats[key] = {"win": win, "box": box}
            win.bind("<Destroy>", lambda e: self._chats.pop(key, None) if e.widget is win else None)
            self._place(win, 100)  # below the bar
        box = chat["box"]
        box.config(state="normal")
        box.insert("end", "%s  %s\n" % (time.strftime("%H:%M"), clean(text, 2000)))
        box.config(state="disabled")
        box.see("end")
        chat["win"].lift()


def _in_session_zero() -> bool:
    """Windows services live in session 0, where a window exists but nobody sees it."""
    if os.name != "nt":
        return False
    import ctypes
    sid = ctypes.c_ulong(0)
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        return True
    return sid.value == 0


def create():
    """The desktop UI, or NoUi (which declines everything) when there is none."""
    try:
        if _in_session_zero():
            return NoUi("tidak ada desktop (session 0)")
        return TkUi()
    except Exception as exc:  # no tkinter, no display
        return NoUi("dialog tidak tersedia: %s" % exc)
