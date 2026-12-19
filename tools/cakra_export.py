#!/usr/bin/env python3
"""CAKRA-31: backup export from the command line (for cron / scheduled backups).

Run on the Cakra server, from the app directory, with the app's Python:

    .venv/bin/python tools/cakra_export.py export --from 2026-10-01 --to 2026-12-31 \\
        --out /backup/cakra-2026Q4.zip --password-file /root/cakra-export.pw
    .venv/bin/python tools/cakra_export.py export --last-days 92 --out /backup/cakra-$(date +%F).zip \\
        --password-file /root/cakra-export.pw
    .venv/bin/python tools/cakra_export.py verify /backup/cakra-2026Q4.zip --password-file /root/cakra-export.pw

    .venv/bin/python tools/cakra_export.py export --last-days 92 --out /backup/q.zip --generate
    .venv/bin/python tools/cakra_export.py export --last-days 92 --out /backup/q.zip \
        --generate --password-out /root/q.pw

The password is never taken from the command line (it would show in `ps` and the
shell history): --password-file (mode 0600, first line), the environment variable
CAKRA_EXPORT_PASSWORD, or typed twice at the prompt.  Same rules as the panel
(CAKRA-84: minimum 12 characters, not a common password, no product or tenant
name, an estimated strength of at least 70 bits): the archive is only as strong as
its password.  --generate makes a random 6-word passphrase (EFF word list, ~77
bits) instead: printed once on the terminal, or written to a NEW 0600 file with
--password-out (needed when there is no terminal, e.g. cron).  --out must not be
in a folder other users can write to.  DATA_DIR comes from the app's .env like the
server.

Exit codes: 0 ok, 1 export or check failed, 2 usage error.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
import sys
import time
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _password(args, confirm: bool) -> str:
    if args.password_file:
        p = Path(args.password_file)
        try:
            mode = p.stat().st_mode
        except OSError as exc:
            raise SystemExit("password file: %s" % exc.strerror)
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            print("warning: %s can be read by other users (chmod 600)" % p, file=sys.stderr)
        return p.read_text(encoding="ascii", errors="strict").splitlines()[0] if p.stat().st_size else ""
    if os.environ.get("CAKRA_EXPORT_PASSWORD"):
        return os.environ["CAKRA_EXPORT_PASSWORD"]
    if not sys.stdin.isatty():
        raise SystemExit("no password: use --password-file or CAKRA_EXPORT_PASSWORD")
    pw = getpass.getpass("Kata sandi arsip: ")
    if confirm and getpass.getpass("Ulangi kata sandi: ") != pw:
        raise SystemExit("kata sandi tidak sama")
    return pw


def _unsafe_dir(folder: Path) -> str:
    """CAKRA-84 (N15): another user who can write into the --out folder could plant
    a link there. '' when the folder is fine."""
    try:
        st = folder.stat()
    except OSError as exc:
        return "%s: %s" % (folder, exc.strerror)
    if st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and st.st_uid != os.getuid()):
        return ("%s can be written by other users; choose a folder only you can write to"
                % folder)
    if hasattr(os, "getuid") and st.st_uid not in (0, os.getuid()):
        return "%s belongs to another user; choose your own folder" % folder
    return ""


def _write_new_secret(path: Path, text: str) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(text + "\n")


def cmd_export(args) -> int:
    from server.core import (auth, backup_export as bx, events, pam_access, remote_assist,
                             secure_audit)
    events.init_db()
    secure_audit.init_db()
    auth.init_db()
    remote_assist.init_db()
    pam_access.init_db()
    bx.init_db()
    if args.last_days:
        end = date.today() - timedelta(days=1)
        start = end - timedelta(days=args.last_days - 1)
        d0, d1 = start.isoformat(), end.isoformat()
    else:
        d0, d1 = args.date_from, args.date_to
    if not d0 or not d1:
        print("give --from and --to, or --last-days", file=sys.stderr)
        return 2
    try:
        t0, t1 = bx.parse_range(d0, d1)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    tenant = None if args.tenant in ("", "all", "*") else args.tenant
    out = Path(os.path.abspath(args.out))
    if out.is_symlink():
        print("%s is a symbolic link; give the real path" % out, file=sys.stderr)
        return 2
    if out.exists() and not args.force:
        print("%s exists (use --force)" % out, file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    bad = _unsafe_dir(out.parent)
    if bad:
        print(bad, file=sys.stderr)
        return 2
    if args.generate:
        from server.core import passphrase
        if args.password_out:
            pout = Path(os.path.abspath(args.password_out))
            bad = _unsafe_dir(pout.parent)
            if bad:
                print(bad, file=sys.stderr)
                return 2
        elif not sys.stderr.isatty():
            print("--generate without a terminal: add --password-out FILE", file=sys.stderr)
            return 2
        pw = passphrase.generate()
        if args.password_out:
            try:
                _write_new_secret(pout, pw)
            except OSError as exc:
                print("--password-out %s: %s (it must not exist yet)" % (pout, exc.strerror),
                      file=sys.stderr)
                return 2
            print("kata sandi arsip ditulis ke %s (0600). Simpan terpisah dari arsip." % pout,
                  file=sys.stderr)
        else:
            print("\nKATA SANDI ARSIP (hanya tampil sekali, simpan sekarang):\n\n    %s\n" % pw,
                  file=sys.stderr)
    else:
        pw = _password(args, confirm=True)
    names = tuple(x for x in (tenant, os.environ.get("SUDO_USER"), getpass.getuser()) if x)
    problem = bx.password_problem(pw, names)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    actor = "cli:%s" % (os.environ.get("SUDO_USER") or getpass.getuser())
    t = time.time()
    try:
        x = bx.start(actor, tenant, t0, t1, pw, source="cli", wait=True, out_path=out,
                     names=names, generated=bool(args.generate))
    except (ValueError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    finally:
        pw = None  # noqa: F841
    if x["status"] != "ready":
        print("export failed: %s" % x["error"], file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, "file": str(out), "bytes": x["bytes"], "sha256": x["sha256"],
                      "from": x["day_from"], "to": x["day_to"], "tenant": tenant or "*",
                      "counts": x["counts"], "seconds": round(time.time() - t, 1)}, indent=1))
    return 0


def cmd_verify(args) -> int:
    from server.core import zip_aes
    pw = _password(args, confirm=False)
    try:
        got = zip_aes.hash_entries(args.archive, pw.encode("ascii"))
        manifest = json.loads(zip_aes.read_entry(args.archive, pw.encode("ascii"), "manifest.json"))
    except zip_aes.BadPassword:
        print("kata sandi salah", file=sys.stderr)
        return 1
    except (ValueError, KeyError, OSError) as exc:
        print("arsip rusak: %s" % exc, file=sys.stderr)
        return 1
    bad = []
    for f in manifest.get("files", []):
        have = got.get(f["path"])
        if not have or have != (f["bytes"], f["sha256"]):
            bad.append(f["path"])
    extra = set(got) - {f["path"] for f in manifest.get("files", [])} - {"manifest.json"}
    if bad or extra:
        print("MISMATCH: %s" % ", ".join(sorted(bad + list(extra))[:20]), file=sys.stderr)
        return 1
    print("OK %d file cocok dengan manifest (%s s.d. %s, tenant %s)" % (
        len(manifest.get("files", [])), manifest["range"]["from"], manifest["range"]["to"],
        manifest.get("tenant")))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export", help="write an encrypted export of a period")
    e.add_argument("--from", dest="date_from", help="first day, YYYY-MM-DD")
    e.add_argument("--to", dest="date_to", help="last day (included), YYYY-MM-DD")
    e.add_argument("--last-days", type=int, default=0, help="the N days up to yesterday")
    e.add_argument("--tenant", default="all", help="one tenant, or all (default)")
    e.add_argument("--out", required=True, help="archive path (.zip)")
    e.add_argument("--password-file", help="file with the password on its first line")
    e.add_argument("--generate", action="store_true",
                   help="make a random 6-word passphrase (shown once / --password-out)")
    e.add_argument("--password-out", help="with --generate: write the passphrase to this NEW file")
    e.add_argument("--force", action="store_true", help="overwrite --out")
    v = sub.add_parser("verify", help="open an archive and check every SHA-256")
    v.add_argument("archive")
    v.add_argument("--password-file")
    args = ap.parse_args(argv)
    return cmd_export(args) if args.cmd == "export" else cmd_verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
