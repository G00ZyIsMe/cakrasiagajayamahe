"""CAKRA-84 (N13): passwords for the backup export archive.

The archive is WinZip AES (AE-2): PBKDF2-HMAC-SHA1 with 1000 rounds, fixed by the
format, plus a 2-byte password check. A GPU tries millions of passwords a second
against it offline, so the archive is exactly as strong as its password.

- generate(): the default. Six words from the EFF Large Wordlist (7776 English
  words, eff_large_wordlist.txt next to this file, CC BY 3.0) picked with
  `secrets`, joined by "-": log2(7776^6) = 77.5 bits. English, because the list is
  made for this (no near-duplicates, easy to type); there is no comparable
  Indonesian list. Shown once in the panel, never stored or logged.
- check(pw, names): a password the admin types instead. Pure Python estimate in
  the spirit of zxcvbn: the password is split into the cheapest pieces an
  attacker would guess (common passwords, dictionary words with l33t and capital
  changes, keyboard and alphabet runs, repeats, years and dates, digits, random
  characters) and the bits of the pieces are added up. Refused below MIN_BITS,
  when it is a common password, or when it contains the product name, the tenant
  or another name given in `names`. Conservative on purpose: when unsure it
  counts fewer bits.
"""
from __future__ import annotations

import math
import re
import secrets
from functools import lru_cache
from pathlib import Path

WORDS = 6
SEPARATOR = "-"
MIN_BITS = 70
PRODUCT_NAMES = ("cakra", "siaga", "cakrasiaga", "garuda", "zerone", "nextera", "satsiber")

# The most common passwords (rockyou/HIBP tops plus Indonesian ones). A password
# equal to one of these, ignoring case, l33t and digits/symbols at the end, is refused.
COMMON = """
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123
baseball abc123 football monkey letmein 696969 shadow master 666666 qwertyuiop 123321
mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212 000000 qazwsx
123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley
batman andrew tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel
starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn 555555
11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess joshua cheese
amanda summer love ashley nicole chelsea biteme matthew access yankees 987654321 dallas
austin thunder taylor matrix minecraft welcome welcome1 admin admin123 administrator
root toor passw0rd password1 password123 p@ssw0rd p@ssword qwerty123 1q2w3e4r 1q2w3e4r5t
zaq12wsx abcd1234 secret changeme default guest login test test123 user demo letmein1
iloveyou1 sayang sayangku cintaku cinta bismillah indonesia jakarta merdeka garuda rahasia
sandi katasandi kata sandi bandung surabaya persija persib doraemon naruto anjing kucing
correcthorsebatterystaple trustno1 letmein123 qwerty12345 asdfghjkl
""".split()

# Common Indonesian words (people type passwords in their own language). Counted
# like dictionary words, so "Cadangan-Triwulan-2026!" is not scored as random letters.
INDONESIAN = """
ada adik air akan aku aman anak angin apa api atas awal ayah ayam bagus bahagia baik
baju bakso balik bambu bandar bangun bank banyak baru batu bawah bayar bebas beli benar
berani besar besok biasa bintang biru bisa bola bulan bunga buku buruk cadangan cahaya
cantik cepat cerah cinta coba contoh cucu cuma dalam damai dan danau dapur darat data
datang daun dekat depan desa dia dingin doa dua dunia emas empat enak enam esok gajah
gelap gembira gerbang gigi gula gunung guru hadir hari harimau harta hati hebat hijau
hidup hitam hujan hutan ibu ikan indah ingat istri itu jalan jalanku jam jambu janji jati
jauh jawa jendela jeruk jiwa juara jumat jumpa kabar kakak kaki kamar kamis kami kantor
kapal kasih kata kawan kayu kebun kecil kelapa keluarga kemarin kembali kepala kerja
keras kertas kita kopi kota kuat kucing kuning lagi lahir laku laut lima lupa macan
makan malam mana mangga manis mas masuk mata matahari mawar melati merah merdeka minggu
minum mobil muda mulai murah nama nasi negara nenek nomor nusantara oke orang padi pagi
pahlawan pak panas pantai pasar pelangi pena pergi perak pintar pintu pohon pulang puncak
putih rabu rahasia raja rakyat ramai rasa rindu rumah rusa sabtu sahabat saja sakti salam
sama sampai sandi sangat sapi satu saya sayang sehat sekolah selasa semangat semua senang
senin sepeda siang sinar suami suka sungai surya susu tahun tanah tangan tani tanya
tembok teman tempat tenang tengah terang tiga tidur tiga timur tinggi triwulan tua tujuh
tulus udara ular ulang umur untuk utara wangi warna waktu wanita yakin
januari februari maret april mei juni juli agustus september oktober november desember
""".split()

_LEET = str.maketrans({"0": "o", "1": "l", "!": "i", "|": "i", "3": "e", "4": "a", "@": "a",
                       "5": "s", "$": "s", "7": "t", "+": "t", "8": "b", "9": "g", "2": "z"})
_ROWS = ("`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
         "abcdefghijklmnopqrstuvwxyz", "01234567890")
_YEAR = re.compile(r"(19[0-9]{2}|20[0-9]{2})")


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    path = Path(__file__).with_name("eff_large_wordlist.txt")
    words = tuple(w.strip() for w in path.read_text("utf-8").splitlines()
                  if w.strip() and not w.startswith("#"))
    if len(words) != 7776 or len(set(words)) != 7776:
        raise RuntimeError("eff_large_wordlist.txt rusak (%d kata)" % len(words))
    return words


def generate(words: int = WORDS) -> str:
    """A fresh random passphrase; never stored by this module."""
    wl = wordlist()
    return SEPARATOR.join(secrets.choice(wl) for _ in range(int(words)))


def generated_bits(words: int = WORDS) -> float:
    return words * math.log2(len(wordlist()))


@lru_cache(maxsize=1)
def _dictionary() -> dict[str, float]:
    """word -> bits to guess it as one piece (rank-like: common words cost less)."""
    d: dict[str, float] = {}
    for w in COMMON:
        d.setdefault(w, math.log2(len(COMMON)))
    for w in INDONESIAN:
        d.setdefault(w, math.log2(4096))      # as if from a 4096-word Indonesian list
    wl_bits = math.log2(len(wordlist()))   # an attacker uses this very list first
    for w in wordlist():
        if len(w) >= 3:
            d.setdefault(w.replace("-", ""), wl_bits)
    return d


def _run_len(s: str, i: int) -> int:
    """Length of a keyboard/alphabet run (either way) or a repeat starting at s[i]."""
    best = 1
    for row in _ROWS:
        for seq in (row, row[::-1]):
            j = i
            pos = seq.find(s[j]) if j < len(s) else -1
            while pos != -1 and j + 1 < len(s) and pos + 1 < len(seq) and seq[pos + 1] == s[j + 1]:
                j, pos = j + 1, pos + 1
            best = max(best, j - i + 1)
    j = i
    while j + 1 < len(s) and s[j + 1] == s[i]:
        j += 1
    return max(best, j - i + 1)


def _char_bits(ch: str) -> float:
    if ch.isdigit():
        return math.log2(10)
    if ch.islower():
        return math.log2(26)
    if ch.isupper():
        return math.log2(26) + 1
    if ch in " -_.":
        return 2.0          # the usual separators between words: almost free to guess
    return math.log2(33)


def estimate_bits(pw: str) -> float:
    """Cheapest split of `pw` into guessable pieces (dynamic programming)."""
    raw = str(pw or "")
    low = raw.lower()
    plain = low.translate(_LEET)
    dic = _dictionary()
    n = len(raw)
    best = [0.0] + [math.inf] * n
    for i in range(n):
        if best[i] == math.inf:
            continue
        # one random character
        best[i + 1] = min(best[i + 1], best[i] + _char_bits(raw[i]))
        # dictionary word (also l33t, any case): word bits + 1 for case + 1 for l33t
        for j in range(i + 3, min(n, i + 20) + 1):
            for cand, extra in ((low[i:j], 0.0), (plain[i:j], 1.0)):
                if cand in dic:
                    caps = 0.0 if raw[i:j] in (cand, cand.capitalize()) else 2.0 if \
                        raw[i:j].upper() == raw[i:j] else (j - i) * 0.5
                    if raw[i:j] == cand.capitalize() and raw[i:j] != cand:
                        caps = 1.0
                    best[j] = min(best[j], best[i] + dic[cand] + extra + caps)
        # keyboard / alphabet run or repeat: cheap
        k = _run_len(low, i)
        if k >= 3:
            best[i + k] = min(best[i + k], best[i] + math.log2(len(_ROWS) * 2 * 47) + math.log2(k))
        # a year (or the start of a date)
        m = _YEAR.match(raw, i)
        if m:
            best[m.end()] = min(best[m.end()], best[i] + math.log2(150))
        # a run of digits: guessed as a number up to its length
        j = i
        while j < n and raw[j].isdigit():
            j += 1
        if j - i >= 2:
            best[j] = min(best[j], best[i] + (j - i) * math.log2(10) - 1)
    return best[n]


def _norm(s: str) -> str:
    return re.sub(r"[^a-z]", "", str(s or "").lower().translate(_LEET))


def check(pw, names=()) -> str:
    """'' when the password is strong enough, else the reason (Indonesian)."""
    if not isinstance(pw, str) or not pw:
        return "Kata sandi wajib diisi."
    low = pw.lower()
    core = re.sub(r"[\d\W_]+$", "", low)
    core = re.sub(r"^[\d\W_]+", "", core)
    if low in COMMON or core in COMMON or low.translate(_LEET) in COMMON or \
            core.translate(_LEET) in COMMON or _norm(pw) in COMMON:
        return "Kata sandi ini termasuk yang paling sering dipakai. Pakai kata sandi buatan sistem."
    flat = _norm(pw)
    for name in tuple(PRODUCT_NAMES) + tuple(names or ()):
        nm = _norm(name)
        if len(nm) >= 4 and nm in flat:
            return "Kata sandi tidak boleh memuat nama produk, tenant, atau nama Anda (%s)." % name
    bits = estimate_bits(pw)
    if bits < MIN_BITS:
        return ("Kata sandi terlalu mudah ditebak (kekuatan sekitar %d bit, minimal %d). Pakai "
                "kata sandi buatan sistem, atau 5-6 kata acak." % (int(bits), MIN_BITS))
    return ""
