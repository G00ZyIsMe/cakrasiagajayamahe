#!/usr/bin/env python3
"""Audit UI berbasis browser (Playwright + Chromium sistem).

Kriteria lulus:
  PASS  : jumlah grup nav = 4; hover membuka dropdown dan tetap terbuka saat
          kursor bergerak ke item; klik label grup menavigasi; klik item
          menavigasi; tabel >8 baris punya toolbar; paginasi default <=25;
          page-size 10 menampilkan 10 baris; pencarian hanya menyisakan baris
          yang memuat kata kunci; /ops memuat shell.
  FAIL  : salah satu invariant di atas tidak terpenuhi.
  SKIP  : Playwright/Chromium tidak tersedia (bukan kegagalan produk).

Jalankan: python3 tools/ui_audit.py [--base http://127.0.0.1:8080]
"""
import argparse
import json
import re
import sys
import urllib.request
from urllib.parse import urlparse

RESULTS = []


def record(name, ok, detail=""):
    RESULTS.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + ((" " + detail) if detail else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="WXtIopltYYcrlgluchZCsHvC")
    ap.add_argument("--chromium", default="/usr/bin/chromium")
    args = ap.parse_args()
    base = args.base.rstrip("/")

    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        print("SKIP playwright tidak tersedia:", e)
        return 0

    body = json.dumps({"username": args.user, "password": args.password}).encode()
    req = urllib.request.Request(base + "/api/login", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        tok = json.loads(urllib.request.urlopen(req, timeout=10).read())["token"]
    except Exception as e:
        print("FAIL login:", e)
        return 1

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=True, executable_path=args.chromium,
                                        args=["--no-sandbox"])
        except Exception as e:
            print("SKIP chromium tidak tersedia:", e)
            return 0
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        ctx.add_cookies([{"name": "garuda_token", "value": tok, "url": base}])
        ctx.add_init_script("localStorage.setItem('garuda_token', %r)" % tok)
        pg = ctx.new_page()

        pg.goto(base + "/", wait_until="domcontentloaded")
        pg.wait_for_timeout(900)
        groups = pg.locator(".garuda-nav-trigger .garuda-nav-text").all_inner_texts()
        record("nav 4 grup", len(groups) == 4, str(groups))
        record("label grup", groups == ["Operasi & Insiden", "Intelijen & Analisis",
                                        "Infrastruktur", "Akses & Lab"], str(groups))

        trig = pg.locator(".garuda-nav-trigger", has_text="Infrastruktur")
        box = trig.bounding_box()
        pg.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
        pg.wait_for_timeout(300)
        dd = pg.locator(".garuda-nav-item", has_text="Infrastruktur").locator(".garuda-dropdown")
        try:
            dd.wait_for(state="visible", timeout=3000)
            dropdown_visible = True
        except Exception:
            dropdown_visible = False
        record("dropdown tampil saat hover", dropdown_visible)
        sub = dd.locator(".garuda-sublink").first
        sb = sub.bounding_box()
        pg.mouse.move(sb["x"] + 20, sb["y"] + sb["height"] / 2, steps=12)
        pg.wait_for_timeout(200)
        record("dropdown tetap terbuka saat kursor turun", dd.is_visible())
        sub.click()
        pg.wait_for_url(lambda url: urlparse(url).path.rstrip("/") in ("/edr", "/edr.html"), timeout=15000)
        record("klik item menavigasi", urlparse(pg.url).path.rstrip("/") in ("/edr", "/edr.html"), pg.url)

        pg.goto(base + "/", wait_until="domcontentloaded")
        pg.locator(".garuda-nav-trigger", has_text="Intelijen & Analisis").click()
        pg.wait_for_url(lambda url: urlparse(url).path.rstrip("/") in ("/radar", "/radar.html"), timeout=15000)
        record("klik label grup menavigasi", urlparse(pg.url).path.rstrip("/") in ("/radar", "/radar.html"), pg.url)

        pg.goto(base + "/edr", wait_until="domcontentloaded")
        pg.wait_for_timeout(2200)
        record("toolbar tabel ada", pg.locator(".table-tools").count() >= 2,
               str(pg.locator(".table-tools").count()))

        vis_tables = pg.locator("table:visible")
        chosen, best = None, 0
        for i in range(vis_tables.count()):
            n = vis_tables.nth(i).locator("tbody tr").count()
            if n > best:
                best, chosen = n, i
        record("tabel besar ditemukan", chosen is not None and best > 8, str(best))
        if chosen is None:
            browser.close()
            return 1

        table = vis_tables.nth(chosen)
        bar = table.locator("xpath=..").locator(
            "xpath=preceding-sibling::div[contains(@class,'table-tools')][1]")
        total = table.locator("tbody tr").count()
        visible = table.locator("tbody tr:not([hidden])").count()
        record("paginasi default <=25", visible <= 25, f"{visible}/{total}")

        bar.locator(".table-size").select_option("10")
        pg.wait_for_timeout(200)
        record("page size 10", table.locator("tbody tr:not([hidden])").count() == 10,
               str(table.locator("tbody tr:not([hidden])").count()))

        text = table.locator("tbody tr:not([hidden])").first.inner_text()
        words = re.findall(r"[A-Za-z0-9_.:-]{4,}", text)
        term = words[0] if words else text.strip()[:6]
        bar.locator(".table-search").fill(term)
        pg.wait_for_timeout(300)
        rows = table.locator("tbody tr:not([hidden])")
        n = rows.count()
        ok = n >= 1 and all(term.lower() in rows.nth(i).inner_text().lower() for i in range(n))
        record("pencarian memfilter baris", ok, f"term={term!r} n={n}")

        pg.goto(base + "/ops", wait_until="domcontentloaded")
        pg.wait_for_timeout(800)
        record("/ops memuat shell", pg.locator(".garuda-shell").count() == 1)
        browser.close()

    counts = {"PASS": sum(r["status"] == "PASS" for r in RESULTS),
              "FAIL": sum(r["status"] == "FAIL" for r in RESULTS)}
    print("\nRingkasan:", counts)
    with open("ui-audit.json", "w", encoding="utf-8") as fh:
        json.dump({"summary": counts, "results": RESULTS}, fh, indent=2, ensure_ascii=False)
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
