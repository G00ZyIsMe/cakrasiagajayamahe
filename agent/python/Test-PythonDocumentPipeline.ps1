# Test-PythonDocumentPipeline.ps1
# =============================================================================
# Buat fixture dokumen nyata di folder Documents, tunggu daemon DLP, lalu
# tampilkan baris activity.db untuk folder uji tersebut.
#
# Jalankan sebagai Administrator (task DLP berjalan sebagai user yang sama):
#   .\Test-PythonDocumentPipeline.ps1 -WaitSeconds 240
#
# Positif : DOCX/XLSX/PPTX/PDF berisi NIK + konteks.
# Negatif : DOCX/XLSX hanya email/RAHASIA, harus tidak menghasilkan event.
# =============================================================================
[CmdletBinding()]
param(
    [int]$WaitSeconds = 240,
    [string]$PythonExe = "",
    [string]$TargetDir = "C:\Program Files\CakraDlpAgent",
    [string]$DbPath = ""
)

$ErrorActionPreference = "Stop"
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Err($m)  { Write-Host "[!] $m" -ForegroundColor Red }

if (-not $PythonExe) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) { $PythonExe = $cmd.Source }
}
if (-not $PythonExe -or -not (Test-Path $PythonExe)) {
    Write-Err "python.exe tidak ditemukan. Set -PythonExe eksplisit."
    exit 1
}
if (-not (Test-Path (Join-Path $TargetDir "dlp_agent.py"))) {
    Write-Err "Agent tidak ditemukan di $TargetDir"
    exit 1
}

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$testDir = Join-Path $env:USERPROFILE "Documents\DLP-DocTest-$stamp"
New-Item -ItemType Directory -Path $testDir -Force | Out-Null
Write-Step "Folder uji: $testDir"

$maker = @'
import base64, os, sys
out = sys.argv[1]

from docx import Document
p = os.path.join(out, "ktp.docx")
d = Document()
d.add_paragraph("NIK 3273010101900002")
d.add_paragraph("Nama: BUDI SANTOSO")
t = d.add_table(rows=1, cols=2)
t.rows[0].cells[0].text = "NPWP"
t.rows[0].cells[1].text = "09.123.456.7-901.000"
d.sections[0].header.paragraphs[0].text = "HEADER NIK 3273010101900002"
d.sections[0].footer.paragraphs[0].text = "FOOTER RAHASIA"
d.save(p)

from openpyxl import Workbook
from openpyxl.comments import Comment
p = os.path.join(out, "data.xlsx")
wb = Workbook(); ws = wb.active; ws.title = "Karyawan"
ws["A1"] = "NIK"; ws["B1"] = "3273010101900002"
ws["C1"] = "Nama"; ws["D1"] = "BUDI SANTOSO"
ws["B1"].comment = Comment("NIK 3273010101900002", "admin")
ws2 = wb.create_sheet("Rahasia"); ws2.sheet_state = "hidden"
ws2["A1"] = "password = Str0ng!Passw0rd"
wb.save(p)

from pptx import Presentation
from pptx.util import Inches
p = os.path.join(out, "deck.pptx")
prs = Presentation(); s = prs.slides.add_slide(prs.slide_layouts[1])
s.shapes.title.text = "Data Karyawan"
s.placeholders[1].text = "NIK 3273010101900002"
tbl = s.shapes.add_table(1, 2, Inches(1), Inches(3), Inches(4), Inches(1)).table
tbl.cell(0, 0).text = "NPWP"; tbl.cell(0, 1).text = "09.123.456.7-901.000"
s.notes_slide.notes_text_frame.text = "catatan: NIK 3273010101900002"
prs.save(p)

p = os.path.join(out, "scan.pdf")
PDF = "JVBERi0xLjMKJZOMi54gUmVwb3J0TGFiIEdlbmVyYXRlZCBQREYgZG9jdW1lbnQgKG9wZW5zb3VyY2UpCjEgMCBvYmoKPDwKL0YxIDIgMCBSCj4+CmVuZG9iagoyIDAgb2JqCjw8Ci9CYXNlRm9udCAvSGVsdmV0aWNhIC9FbmNvZGluZyAvV2luQW5zaUVuY29kaW5nIC9OYW1lIC9GMSAvU3VidHlwZSAvVHlwZTEgL1R5cGUgL0ZvbnQKPj4KZW5kb2JqCjMgMCBvYmoKPDwKL0NvbnRlbnRzIDcgMCBSIC9NZWRpYUJveCBbIDAgMCA1OTUuMjc1NiA4NDEuODg5OCBdIC9QYXJlbnQgNiAwIFIgL1Jlc291cmNlcyA8PAovRm9udCAxIDAgUiAvUHJvY1NldCBbIC9QREYgL1RleHQgL0ltYWdlQiAvSW1hZ2VDIC9JbWFnZUkgXQo+PiAvUm90YXRlIDAgL1RyYW5zIDw8Cgo+PiAKICAvVHlwZSAvUGFnZQo+PgplbmRvYmoKNCAwIG9iago8PAovUGFnZU1vZGUgL1VzZU5vbmUgL1BhZ2VzIDYgMCBSIC9UeXBlIC9DYXRhbG9nCj4+CmVuZG9iago1IDAgb2JqCjw8Ci9BdXRob3IgKGFub255bW91cykgL0NyZWF0aW9uRGF0ZSAoRDoyMDI2MTIxMjE3NTEzMiswNycwMCcpIC9DcmVhdG9yIChhbm9ueW1vdXMpIC9LZXl3b3JkcyAoKSAvTW9kRGF0ZSAoRDoyMDI2MTIxMjE3NTEzMiswNycwMCcpIC9Qcm9kdWNlciAoUmVwb3J0TGFiIFBERiBMaWJyYXJ5IC0gXChvcGVuc291cmNlXCkpIAogIC9TdWJqZWN0ICh1bnNwZWNpZmllZCkgL1RpdGxlICh1bnRpdGxlZCkgL1RyYXBwZWQgL0ZhbHNlCj4+CmVuZG9iago2IDAgb2JqCjw8Ci9Db3VudCAxIC9LaWRzIFsgMyAwIFIgXSAvVHlwZSAvUGFnZXMKPj4KZW5kb2JqCjcgMCBvYmoKPDwKL0ZpbHRlciBbIC9BU0NJSTg1RGVjb2RlIC9GbGF0ZURlY29kZSBdIC9MZW5ndGggMTA3Cj4+CnN0cmVhbQpHYXBRaDBFPUYsMFVcSDNUXHBOWVReUUtrP3RjPklQLDtXI1UxXjIzaWhQRU1fP0NXNEtJU2k8IVs3YCNPQl9xdTU+UTIkQGo/JikiJSpYLDFdUlMlOW5lWltLYixodC0zWiIlTy88UXR+PmVuZHN0cmVhbQplbmRvYmoKeHJlZgowIDgKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMDYxIDAwMDAwIG4gCjAwMDAwMDAwOTIgMDAwMDAgbiAKMDAwMDAwMDE5OSAwMDAwMCBuIAowMDAwMDAwNDAyIDAwMDAwIG4gCjAwMDAwMDA0NzAgMDAwMDAgbiAKMDAwMDAwMDczMSAwMDAwMCBuIAowMDAwMDAwNzkwIDAwMDAwIG4gCnRyYWlsZXIKPDwKL0lEIApbPGU3MTUwNDU2MzhkOGVkMDQ4YzUwMmJhOTFmYjUxN2I0PjxlNzE1MDQ1NjM4ZDhlZDA0OGM1MDJiYTkxZmI1MTdiND5dCiUgUmVwb3J0TGFiIGdlbmVyYXRlZCBQREYgZG9jdW1lbnQgLS0gZGlnZXN0IChvcGVuc291cmNlKQoKL0luZm8gNSAwIFIKL1Jvb3QgNCAwIFIKL1NpemUgOAo+PgpzdGFydHhyZWYKOTg3CiUlRU9GCg=="
open(p, "wb").write(base64.b64decode(PDF))

p = os.path.join(out, "negative.docx")
d = Document(); d.add_paragraph("email user@example.com"); d.add_paragraph("RAHASIA"); d.save(p)
p = os.path.join(out, "negative.xlsx")
wb = Workbook(); ws = wb.active; ws["A1"] = "email"; ws["B1"] = "user@example.com"; wb.save(p)
print("FIXTURES_OK", out)
'@
$makerPath = Join-Path $testDir "_make_fixtures.py"
[System.IO.File]::WriteAllText($makerPath, $maker, (New-Object System.Text.UTF8Encoding($false)))
& $PythonExe $makerPath $testDir
if ($LASTEXITCODE -ne 0) { Write-Err "Gagal membuat fixture"; exit 1 }
Write-Ok "Fixture dibuat"
Get-ChildItem $testDir -File | Select-Object Name, Length | Format-Table

if (-not $DbPath) {
    $userConfig = Join-Path $env:LOCALAPPDATA "CakraDlp\config-user.json"
    if (Test-Path -LiteralPath $userConfig) {
        try {
            $ucfg = Get-Content -LiteralPath $userConfig -Raw | ConvertFrom-Json
            $candidate = [string]$ucfg.actions_config.log_db_path
            if ($candidate) {
                if (-not [System.IO.Path]::IsPathRooted($candidate)) {
                    $candidate = Join-Path (Split-Path -Parent $userConfig) $candidate
                }
                if (Test-Path -LiteralPath $candidate) { $DbPath = $candidate }
            }
        } catch {}
    }
}
if (-not $DbPath) {
    $userDb = Join-Path $env:LOCALAPPDATA "CakraDlp\activity.db"
    if (Test-Path -LiteralPath $userDb) { $DbPath = $userDb }
    else { $DbPath = Join-Path $env:USERPROFILE "AppData\Local\CakraDlp\system\activity.db" }
}
$db = $DbPath
Write-Step "DB aktivitas: $db"
$query = @'
import sqlite3, sys
db = sys.argv[1]; needle = sys.argv[2]
try:
    c = sqlite3.connect(db)
    rows = c.execute("SELECT timestamp, file_path, detected_types, label, channel, action_taken FROM activity_log WHERE file_path LIKE ? ORDER BY id DESC LIMIT 20", ("%" + needle + "%",)).fetchall()
    for r in rows: print(" | ".join(str(x) for x in r))
    print("COUNT", len(rows))
except Exception as e:
    print("DB_ERROR", e)
'@
$queryPath = Join-Path $env:TEMP "cakra_doc_dbquery.py"
[System.IO.File]::WriteAllText($queryPath, $query, (New-Object System.Text.UTF8Encoding($false)))
$needle = Split-Path $testDir -Leaf
Write-Step "Menunggu daemon scan (maks $WaitSeconds detik)"
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$last = ""
do {
    Start-Sleep -Seconds 15
    $last = & $PythonExe $queryPath $db $needle 2>&1 | Out-String
    Write-Host $last.Trim()
    if ($last -match "COUNT\s+[1-9]") { break }
} while ((Get-Date) -lt $deadline)
if ($last -match "COUNT\s+[1-9]") {
    Write-Ok "Dokumen positif terdeteksi lokal. Cek server event untuk path $testDir"
} else {
    Write-Err "Belum ada baris activity.db untuk $testDir. Cek dlp-startup.log dan interval daemon."
}
Remove-Item $queryPath -Force -ErrorAction SilentlyContinue
