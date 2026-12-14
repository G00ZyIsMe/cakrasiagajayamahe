#!/usr/bin/env python3
"""Writes the CAKRA-39 golden set: samples/ + manifest.json.

Every value is SYNTHETIC: NIKs are generated from the structure rules
(province, district, date of birth, serial) and card numbers from the Luhn
rule with a random seed. No real person or card is in here.

    python -m agent.python.tests_golden.make_golden       (from the repo root)

Re-running gives the same text files (fixed seed). A production false
positive becomes a regression case: add its (synthetic) look-alike to CASES
with label "neg" and the expected reason, then re-run this script and the gate.
"""
from __future__ import annotations

import json
import random
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "samples"
RNG = random.Random(39)


def nik(female=False):
    prov = RNG.choice([11, 12, 31, 32, 33, 34, 35, 36, 51, 61, 64, 71, 73, 82])
    day = RNG.randint(1, 28) + (40 if female else 0)
    return "%02d%02d%02d%02d%02d%02d%04d" % (prov, RNG.randint(1, 30), RNG.randint(1, 30), day,
                                              RNG.randint(1, 12), RNG.randint(60, 99),
                                              RNG.randint(1, 999))


def luhn_complete(prefix, length):
    digits = prefix + "".join(str(RNG.randint(0, 9)) for _ in range(length - len(prefix) - 1))
    for check in "0123456789":
        cand = digits + check
        total, parity = 0, len(cand) % 2
        for i, ch in enumerate(cand):
            n = int(ch)
            if i % 2 == parity:
                n = n * 2 - 9 if n * 2 > 9 else n * 2
            total += n
        if total % 10 == 0:
            return cand
    raise AssertionError


def card(prefix="4532"):
    return luhn_complete(prefix, 16)


def grouped(number):
    return " ".join(number[i:i + 4] for i in range(0, len(number), 4))


def npwp():
    d = "%02d%07d%d%06d" % (RNG.randint(1, 99), RNG.randint(0, 9999999), RNG.randint(0, 9),
                            RNG.randint(0, 999999))
    return "%s.%s.%s.%s-%s.%s" % (d[0:2], d[2:5], d[5:8], d[8], d[9:12], d[12:15])


def nik_like_invalid_province():
    """16 digits that fail the NIK structure (province 00)."""
    return "00" + "".join(str(RNG.randint(0, 9)) for _ in range(14))


NAMES = ["Andi Wibowo", "Sari Lestari", "Rudi Hartono", "Dewi Anggraini", "Agus Salim",
         "Rina Marlina", "Bayu Pratama", "Nina Kurnia"]

CASES = []   # (file name, label, case, expected reason or "", writer)


def case(name, label, kase, expect=""):
    def deco(fn):
        CASES.append((name, label, kase, expect, fn))
        return fn
    return deco


def text(path, body):
    path.write_text(body, "utf-8")


# 1. invoice / order numbers that look like a NIK ---------------------------
@case("invoice_list.txt", "neg", "invoice_like_nik", "NO_CONTEXT")
def _(p):
    rows = ["DAFTAR TAGIHAN DESEMBER"]
    for _ in range(6):
        rows.append("No. Invoice: %s   Total: Rp %d" % (nik(), RNG.randint(100, 999) * 1000))
        rows.append("Order ID %s dikirim via kurir" % nik())
    text(p, "\n".join(rows) + "\n")


@case("form_pelanggan.txt", "pos", "invoice_like_nik")
def _(p):
    text(p, "FORMULIR PELANGGAN\nNo. Invoice: %s\nNama: %s\nNIK: %s\nAlamat: Jl. Melati 5\n"
         % (nik(), NAMES[0], nik()))


# 2. 16-digit IDs that pass Luhn --------------------------------------------
@case("order_ids.csv", "neg", "luhn_ids", "NO_CONTEXT")
def _(p):
    rows = ["order_id,tanggal,total"]
    for i in range(12):
        rows.append("%s,2026-12-%02d,%d" % (card(RNG.choice(["4532", "5412", "6011"])),
                                            i + 1, RNG.randint(10, 99) * 1000))
    text(p, "\n".join(rows) + "\n")


@case("pembayaran.txt", "pos", "luhn_ids")
def _(p):
    text(p, "Konfirmasi pembayaran\nNama pemegang: %s\nNomor Kartu Kredit: %s\nBerlaku: 08/29\n"
         % (NAMES[1], grouped(card("4532"))))


# 3. phone numbers ------------------------------------------------------------
@case("kontak.txt", "neg", "phone_numbers", "")
def _(p):
    rows = ["Daftar kontak vendor"]
    for n in NAMES:
        rows.append("%s  Telp: 0812-%04d-%04d  WA +62 813 %04d %04d  HP 62857%08d" % (
            n, RNG.randint(0, 9999), RNG.randint(0, 9999), RNG.randint(0, 9999),
            RNG.randint(0, 9999), RNG.randint(0, 99999999)))
    text(p, "\n".join(rows) + "\n")


@case("kontak_pelanggan.csv", "pos", "phone_numbers")
def _(p):
    rows = ["nama,no hp,no ktp"]
    for n in NAMES[:4]:
        rows.append("%s,0812%08d,%s" % (n, RNG.randint(0, 99999999), nik()))
    text(p, "\n".join(rows) + "\n")


# 4. dates and timestamps -----------------------------------------------------
@case("timestamps.log", "neg", "dates_timestamps", "")
def _(p):
    rows = []
    for _ in range(15):
        rows.append("ts=%d%02d%02d%02d%02d%02d%03d epoch_ms=%d at 2026-12-%02dT10:%02d:07.123456Z" % (
            2026, 12, RNG.randint(1, 28), RNG.randint(0, 23), RNG.randint(0, 59),
            RNG.randint(0, 59), RNG.randint(0, 999), 1765000000000 + RNG.randint(0, 10**9),
            RNG.randint(1, 28), RNG.randint(0, 59)))
        rows.append("timestamp: %s" % nik())
    text(p, "\n".join(rows) + "\n")


@case("biodata.txt", "pos", "dates_timestamps")
def _(p):
    text(p, "BIODATA\nNama : %s\nTanggal lahir : 15-05-1990\nNIK  :\n%s\n" % (NAMES[2], nik()))


# 5. source code with test card constants ------------------------------------
@case("payment_test.py", "neg", "source_code", "SOURCE_CODE_SKIP")
def _(p):
    text(p, "TEST_CARD = '4111111111111111'\nOTHER = '%s'\nNIK = '%s'\n"
         "def test_pay():\n    assert pay(TEST_CARD)\n" % (card(), nik()))


@case("readme_dev.md", "neg", "source_code", "SAMPLE_DATA")
def _(p):
    text(p, "# Payment gateway\n\nUse the test cards:\n\n```\ncard_number = '4242424242424242'\n"
         "card number 5555 5555 5555 4444\n```\n")


@case("catatan_insiden.md", "pos", "source_code")
def _(p):
    text(p, "# Insiden 12 Des\n\nLog produksi berisi data asli:\n\n```\ncard_number=%s\n```\n"
         % card("5412"))


# 6. sample / template documents ----------------------------------------------
@case("formulir.txt", "neg", "sample_template", "SAMPLE_DATA")
def _(p):
    text(p, "CONTOH PENGISIAN FORMULIR\nNama: Budi\nNIK: %s\nNo. Kartu Kredit: %s\n"
         % (nik(), grouped(card())))


@case("template_formulir.docx", "neg", "sample_template", "SAMPLE_DATA")
def _(p):
    import docx
    d = docx.Document()
    d.add_paragraph("Formulir pendaftaran")
    t = d.add_table(rows=2, cols=2)
    t.cell(0, 0).text, t.cell(0, 1).text = "NIK", nik()
    t.cell(1, 0).text, t.cell(1, 1).text = "Nama", "Isi nama"
    d.save(str(p))


@case("formulir_terisi.docx", "pos", "sample_template")
def _(p):
    import docx
    d = docx.Document()
    d.add_paragraph("Formulir pendaftaran nasabah")
    t = d.add_table(rows=2, cols=2)
    t.cell(0, 0).text, t.cell(0, 1).text = "NIK", nik(female=True)
    t.cell(1, 0).text, t.cell(1, 1).text = "Nama", NAMES[3]
    d.save(str(p))


# 7. hashes and UUIDs ---------------------------------------------------------
@case("checksums.txt", "neg", "hashes_uuids", "")
def _(p):
    import hashlib
    rows = []
    for i in range(10):
        rows.append("%s  build-%d.zip" % (hashlib.sha256(str(i).encode()).hexdigest(), i))
        n = nik()
        rows.append("id %s-%s-%s-a1b2-%012d" % (n[:8], n[8:12], n[12:16], RNG.randint(0, 10**11)))
        rows.append("hash: %s" % nik())
    text(p, "\n".join(rows) + "\n")


@case("audit_user.txt", "pos", "hashes_uuids")
def _(p):
    text(p, "user_uuid: 9f1c2e7a-1b2c-4d5e-8f90-1234567890ab  nik: %s  status: aktif\n" % nik())


# 8. log files with long digit runs ------------------------------------------
@case("app.log", "neg", "logs_digits", "")
def _(p):
    rows = []
    for _ in range(20):
        rows.append("2026-12-13 10:00:%02d INFO txid=%s request_id=%s amount=%d" % (
            RNG.randint(0, 59), card(RNG.choice(["4532", "5412"])), nik(), RNG.randint(1, 10**6)))
    text(p, "\n".join(rows) + "\n")


@case("app_debug.log", "pos", "logs_digits")
def _(p):
    text(p, "2026-12-13 10:00:01 DEBUG payload received nik=%s name=%s\n" % (nik(), NAMES[4]))


# 9. spreadsheets of product codes -------------------------------------------
@case("produk.xlsx", "neg", "product_codes", "NO_CONTEXT")
def _(p):
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Kode Produk", "Nama Barang", "Barcode", "Harga"])
    for i in range(30):
        ws.append([nik(), "Barang %d" % i, card("4532"), RNG.randint(1, 500) * 1000])
    wb.save(str(p))


@case("karyawan.xlsx", "pos", "product_codes")
def _(p):
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Nama", "Jabatan", "NIK", "NPWP"])
    for n in NAMES:
        ws.append([n, "Staf", nik(), npwp()])
    wb.save(str(p))


# 10. NIK without a label -----------------------------------------------------
@case("catatan.txt", "neg", "nik_no_label", "NO_CONTEXT")
def _(p):
    text(p, "Rapat 12 Des: nomor %s tercatat di sistem lama, lihat juga %s.\n" % (nik(), nik()))


@case("ktp_ketik.txt", "pos", "nik_no_label")
def _(p):
    text(p, "PROVINSI JAWA BARAT\n%s\nNama : %s\nTempat/Tgl Lahir : BANDUNG, 15-05-1990\n"
         "Jenis Kelamin : LAKI-LAKI\nAlamat : JL. MAWAR 1\nRT/RW : 001/002\nKel/Desa : CIBIRU\n"
         "Kecamatan : CIBIRU\nAgama : ISLAM\n" % (nik(), NAMES[6]))


# extra: credentials, NPWP, plain documents -----------------------------------
@case("aws_docs.md", "neg", "credentials", "SAMPLE_DATA")
def _(p):
    text(p, "Contoh konfigurasi:\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\npassword = changeme\n")


@case("deploy_notes.txt", "pos", "credentials")
def _(p):
    text(p, "Server baru\naws_access_key_id = AKIA%s\n" % "".join(
        RNG.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)))


@case("pajak.txt", "pos", "npwp")
def _(p):
    text(p, "Data wajib pajak\nNama: %s\nNPWP: %s\n" % (NAMES[7], npwp()))


@case("notulen.txt", "neg", "plain", "NO_MATCH")
def _(p):
    text(p, "Notulen rapat mingguan. Target Q1 naik 12%. Hubungi tim di ruang 301.\n")


@case("nik_salah.txt", "neg", "invalid_structure", "INVALID_FORMAT")
def _(p):
    text(p, "NIK: %s\n" % nik_like_invalid_province())


# 11. CAKRA-59: NIK spelling variants and their look-alikes ------------------
# Appended last so the random stream (and every older sample) stays the same.
def fullwidth(s):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s)


def g664(n, sep=" "):
    return sep.join((n[:6], n[6:12], n[12:]))


@case("nik_fullwidth.txt", "pos", "nik_variants")
def _(p):
    text(p, "Surat keterangan\nNama: %s\n%s\n" % (NAMES[5], fullwidth("No. KTP: " + nik())))


@case("nik_label_rapat.txt", "pos", "nik_variants")
def _(p):
    text(p, "Data pemohon %s, noKTP:%s, kota Bandung\n" % (NAMES[0], nik()))


@case("nik_grup.txt", "pos", "nik_variants")
def _(p):
    n = nik(female=True)
    text(p, "Daftar peserta pelatihan\nNama : %s\nNIK : %s\n" % (NAMES[1], g664(n)))


@case("nik_titik.txt", "pos", "nik_variants")
def _(p):
    n, m = nik(), nik()
    text(p, "Lampiran berkas\nNo. KTP %s.%s.%s.%s.%s\nNIK suami: %s\n" % (
        n[:2], n[2:4], n[4:6], n[6:12], n[12:], ".".join(m[i:i + 4] for i in range(0, 16, 4))))


@case("nomor_grup.txt", "neg", "nik_variants", "NO_CONTEXT")
def _(p):
    rows = ["REKAP DOKUMEN GUDANG"]
    for _ in range(4):
        rows.append("No. Invoice: %s   Ref %s" % (g664(nik(), "."), ".".join(
            nik()[i:i + 4] for i in range(0, 16, 4))))
        rows.append("Order ID %s, resi %s" % (g664(nik()), g664(nik(), "-")))
        rows.append("kode %s  telp 0812%02d %06d %04d  tgl 15.05.1990" % (
            g664(nik()), RNG.randint(0, 99), RNG.randint(0, 999999), RNG.randint(0, 9999)))
    text(p, "\n".join(rows) + "\n")


@case("faktur_lebar.txt", "neg", "nik_variants", "NO_CONTEXT")
def _(p):
    rows = [fullwidth("No. Faktur: %s" % nik()), fullwidth("Order ID %s" % g664(nik())),
            "Nomor arsip %s" % fullwidth(nik())]
    text(p, "\n".join(rows) + "\n")


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    manifest = []
    for name, label, kase, expect, fn in CASES:
        fn(OUT / name)
        manifest.append({"file": name, "label": label, "case": kase, "expect": expect})
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", "utf-8")
    print("%d samples in %s" % (len(manifest), OUT))


if __name__ == "__main__":
    main()
