#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cakra DLP document extraction.

Purpose
-------
Extract text from real office documents (Word/Excel/PowerPoint/PDF), text-like
files, ODF, RTF, ZIP and EML without executing macros or external content.

The module is deliberately bounded: file size, page count, sheet/cell count,
slide count, archive entries and total extracted characters all have hard caps.
Unsupported formats return a status instead of raising.

It is optional for dlp_agent.py: if optional libraries are missing, the
extractor returns status="unsupported" / "missing_library" and the caller can
fall back to its legacy extractor.

CAKRA-39 review (agent 2.6.0), changes against the team's ref/dlp_document.py:
  - zip guard before any OOXML/ODF/ZIP is opened: entry count, total unpacked
    size and per-entry compression ratio are capped (zip bombs return
    status="zip_bomb" without unpacking anything)
  - XML parts are read only when their unpacked size is under MAX_ZIP_ENTRY
  - external programs (antiword, catppt, soffice for .doc/.ppt; pdftoppm and
    tesseract for OCR) run only with allow_external_tools=True; the default is
    off, so a scan never starts another process on an untrusted file
  - .xlsx is read with openpyxl read_only=True (streams rows, bounded memory);
    empty cells are kept as "" so table columns stay aligned for the context
    matcher; cell comments are no longer read
  - extracted text is collected in a list (no quadratic string concatenation)
  - .eml members of a ZIP are read (the branch existed but was unreachable)
Macros are never executed: only XML text parts are read.
"""

from __future__ import annotations

import email
import email.policy
import html
import io
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET

# Optional imports. Missing libs are not fatal.
try:
    import docx  # python-docx
except Exception:
    docx = None

try:
    import openpyxl
except Exception:
    openpyxl = None

try:
    import pptx  # python-pptx
except Exception:
    pptx = None

try:
    import pdfplumber
except Exception:
    pdfplumber = None

try:
    import xlrd
except Exception:
    xlrd = None

try:
    import pytesseract
except Exception:
    pytesseract = None

try:
    from pdf2image import convert_from_path
except Exception:
    convert_from_path = None


TEXT_EXTS = {
    ".txt", ".csv", ".log", ".json", ".md", ".markdown", ".xml", ".html", ".htm",
    ".yaml", ".yml", ".ini", ".cfg", ".conf", ".config", ".sql", ".ps1", ".bat",
    ".cmd", ".properties", ".toml", ".env", ".pem", ".key", ".crt", ".csr", ".asc",
    ".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".java", ".go", ".rb", ".php",
    ".cs", ".c", ".cpp", ".h", ".tf", ".tfvars", ".gradle", ".dockerfile",
}

DOTFILE_NAMES = {
    ".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".htpasswd",
    ".pgpass", ".my.cnf", ".bash_history", ".zsh_history", ".aws", ".azure",
}

OFFICE_EXTS = {
    ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
    ".odt", ".ods", ".odp", ".rtf", ".pdf",
}

ARCHIVE_EXTS = {".zip", ".jar", ".war", ".ear"}

W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
A_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
P_NS = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
ODF_TEXT_NS = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
ODF_TABLE_NS = "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}"

MAX_CHARS = 6 * 1024 * 1024
MAX_ZIP_ENTRIES = 200
MAX_ZIP_TOTAL = 48 * 1024 * 1024
MAX_ZIP_ENTRY = 8 * 1024 * 1024
# Zip guard for OOXML / ODF / ZIP containers (checked from the central
# directory before anything is unpacked).
MAX_CONTAINER_ENTRIES = 5000
MAX_CONTAINER_UNPACKED = 96 * 1024 * 1024
MAX_RATIO = 150           # unpacked / packed for one entry above 1 MB unpacked
# CAKRA-40 M11: python-docx / openpyxl / python-pptx load whole XML parts into
# memory (several times their size), so Office and ODF files get tighter limits
# than a plain archive, which is only walked entry by entry.
MAX_OFFICE_UNPACKED = 48 * 1024 * 1024
MAX_OFFICE_ENTRY = 24 * 1024 * 1024
OFFICE_CONTAINER_EXTS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
                         ".odt", ".ods", ".odp"}
ZIP_CONTAINER_EXTS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
                      ".odt", ".ods", ".odp", ".zip", ".jar", ".war", ".ear"}

# Saat memindai isi ZIP, jangan baca source code / installer script. File
# seperti .ps1/.py/.js berisi contoh NIK, password, dan token yang menghasilkan
# false positive massal saat paket instalasi ada di folder Download.
ARCHIVE_MEMBER_EXTS = {
    ".txt", ".csv", ".log", ".json", ".md", ".markdown", ".xml", ".html", ".htm",
    ".yaml", ".yml", ".ini", ".cfg", ".conf", ".config", ".properties", ".toml",
    ".env", ".pem", ".key", ".crt", ".csr", ".asc",
    ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".pdf",
    ".odt", ".ods", ".odp", ".rtf", ".eml",
}


def zip_guard(path: str) -> str:
    """"ok", or why the container is refused ("zip_bomb", "error")."""
    office = _ext(path) in OFFICE_CONTAINER_EXTS
    max_total = MAX_OFFICE_UNPACKED if office else MAX_CONTAINER_UNPACKED
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
    except Exception:
        return "error"
    if len(infos) > MAX_CONTAINER_ENTRIES:
        return "zip_bomb"
    total = 0
    for info in infos:
        total += info.file_size
        if total > max_total or (office and info.file_size > MAX_OFFICE_ENTRY):
            return "zip_bomb"
        if info.file_size > 1024 * 1024 and \
                info.file_size > MAX_RATIO * max(1, info.compress_size):
            return "zip_bomb"
    return "ok"


@dataclass
class Segment:
    location: str
    kind: str
    text: str


@dataclass
class DocumentContent:
    document_type: str = ""
    status: str = "ok"
    segments: list[Segment] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    truncated: bool = False
    size: int = 0

    @property
    def text(self) -> str:
        return "".join(seg.text + "\n" for seg in self.segments)

    def add(self, location: str, kind: str, value: str) -> None:
        value = _clean(value)
        if not value:
            return
        remaining = MAX_CHARS - self.size
        if remaining <= 0:
            self.truncated = True
            return
        if len(value) > remaining:
            value = value[:remaining]
            self.truncated = True
        self.segments.append(Segment(str(location), str(kind), value))
        self.size += len(value) + 1

    def add_meta(self, key: str, value) -> None:
        if value in (None, "", [], {}):
            return
        text = _clean(str(value))
        if text:
            self.metadata[str(key)] = text[:1000]


def _clean(value: str) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", " ").replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \f\v]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip(" \n")   # leading tabs = empty table cells, keep them


def _decode_bytes(raw: bytes, preferred: str | None = None) -> str:
    encodings = []
    if preferred:
        encodings.append(preferred)
    encodings += ["utf-8-sig", "utf-8", "cp1252", "latin-1"]
    for enc in encodings:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def _ext(path: str) -> str:
    base = os.path.basename(path).lower()
    if base in DOTFILE_NAMES:
        return base
    return os.path.splitext(base)[1].lower()


def sniff_extension(path: str) -> str:
    """Deteksi format dari isi file, bukan dari nama/ekstensi.

    Dipakai untuk file yang di-rename (mis. rahasia.docx -> data.bin).
    Mengembalikan ekstensi kanonik atau "" bila tidak dikenali.
    """
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return ""
    if not head:
        return ""
    if head.startswith(b"%PDF-"):
        return ".pdf"
    if head.startswith(b"{\\rtf"):
        return ".rtf"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # OLE2: .doc/.xls/.ppt berbagi signature; .doc adalah tebakan aman
        # untuk jalur legacy (antiword/soffice mendeteksi isi sebenarnya).
        return ".doc"
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
        except Exception:
            return ""
        if "word/document.xml" in names:
            return ".docx"
        if "xl/workbook.xml" in names:
            return ".xlsx"
        if "ppt/presentation.xml" in names:
            return ".pptx"
        if "META-INF/manifest.xml" in names:
            return ".odt"
        return ".zip"
    sample = head.decode("utf-8", "ignore")
    if sample and b"\x00" not in head[:2048]:
        printable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(sample)) > 0.9:
            return ".txt"
    return ""


def _join_texts(values) -> str:
    return "\n".join(str(v) for v in values if v not in (None, ""))


def _xml_text(element) -> str:
    return " ".join(t.text for t in element.iter() if t.tag.endswith("}t") and t.text)


def _strip_html(value: str) -> str:
    try:
        value = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", value)
        value = re.sub(r"(?s)<[^>]+>", " ", value)
        return html.unescape(value)
    except Exception:
        return value


def _strip_rtf(value: str) -> str:
    value = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)
    value = re.sub(r"\\[a-zA-Z]+-?\d* ?", " ", value)
    value = value.replace("{", " ").replace("}", " ")
    return value


# ---------------------------------------------------------------------------
# OOXML / ODF helpers
# ---------------------------------------------------------------------------

def _read_zip_xml(path: str, names: list[str]) -> list[tuple[str, bytes]]:
    out = []
    try:
        with zipfile.ZipFile(path) as zf:
            for name in names:
                try:
                    if zf.getinfo(name).file_size > MAX_ZIP_ENTRY:
                        continue
                    out.append((name, zf.read(name)))
                except KeyError:
                    continue
    except Exception:
        return out
    return out


def _extract_docx(path: str, doc: DocumentContent) -> str:
    if docx is None:
        return "missing_library"
    try:
        document = docx.Document(path)
    except Exception:
        return "error"
    props = document.core_properties
    for attr in ("title", "subject", "author", "keywords", "comments",
                 "last_modified_by", "category"):
        doc.add_meta(attr, getattr(props, attr, None))
    for i, para in enumerate(document.paragraphs):
        if para.text:
            doc.add("word:paragraph:%d" % (i + 1), "paragraph", para.text)
    for ti, table in enumerate(document.tables):
        for ri, row in enumerate(table.rows):
            cells = [cell.text for cell in row.cells if cell.text]
            if cells:
                doc.add("word:table:%d:row:%d" % (ti + 1, ri + 1), "table", "\t".join(cells))
    for si, section in enumerate(document.sections):
        for label, container in (("header", section.header), ("footer", section.footer)):
            try:
                for pi, para in enumerate(container.paragraphs):
                    if para.text:
                        doc.add("word:%s:%d:paragraph:%d" % (label, si + 1, pi + 1),
                                label, para.text)
                for ti, table in enumerate(container.tables):
                    for ri, row in enumerate(table.rows):
                        cells = [cell.text for cell in row.cells if cell.text]
                        if cells:
                            doc.add("word:%s:%d:table:%d:row:%d" % (label, si + 1, ti + 1, ri + 1),
                                    label, "\t".join(cells))
            except Exception:
                continue
    # Text boxes are not exposed by python-docx's paragraph API.
    try:
        for ti, txbx in enumerate(document.element.body.iter(
                "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}txbxContent")):
            text = _xml_text(txbx)
            if text:
                doc.add("word:textbox:%d" % (ti + 1), "textbox", text)
    except Exception:
        pass
    # Comments/footnotes/endnotes are XML parts.
    for part, kind in (("word/comments.xml", "comment"),
                       ("word/footnotes.xml", "footnote"),
                       ("word/endnotes.xml", "endnote")):
        for _, raw in _read_zip_xml(path, [part]):
            try:
                root = ET.fromstring(raw)
            except Exception:
                continue
            tag = W_NS + kind
            for i, node in enumerate(root.iter(tag)):
                text = _xml_text(node)
                if text:
                    doc.add("word:%s:%d" % (kind, i + 1), kind, text)
    return "ok"


def _extract_docx_fallback(path: str, doc: DocumentContent) -> str:
    # If python-docx is missing, read document.xml directly.
    for _, raw in _read_zip_xml(path, ["word/document.xml"]):
        try:
            root = ET.fromstring(raw)
        except Exception:
            return "error"
        for i, para in enumerate(root.iter(W_NS + "p")):
            text = _xml_text(para)
            if text:
                doc.add("word:paragraph:%d" % (i + 1), "paragraph", text)
        return "ok"
    return "missing_library"


def _extract_xlsx(path: str, doc: DocumentContent, max_sheets=100, max_cells=250000) -> str:
    if openpyxl is None:
        return "missing_library"
    try:
        wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
    except Exception:
        return "error"
    cells = 0
    try:
        for si, ws in enumerate(wb.worksheets):
            if si >= max_sheets:
                doc.truncated = True
                break
            doc.add("xlsx:sheet:%s:meta" % ws.title, "sheet-meta", "sheet %s" % ws.title)
            for ri, row in enumerate(ws.iter_rows(values_only=True)):
                values = []
                for value in row:
                    if cells >= max_cells:
                        doc.truncated = True
                        break
                    cells += 1
                    values.append("" if value is None else str(value).replace("\t", " "))
                while values and values[-1] == "":
                    values.pop()
                if any(values):
                    doc.add("xlsx:%s:row:%s" % (ws.title, ri + 1), "row", "\t".join(values))
                if cells >= max_cells:
                    break
            if cells >= max_cells:
                break
    finally:
        try:
            wb.close()
        except Exception:
            pass
    return "ok"


def _extract_xls(path: str, doc: DocumentContent, max_sheets=100, max_cells=250000) -> str:
    if xlrd is None:
        return "missing_library"
    try:
        wb = xlrd.open_workbook(path, on_demand=True)
    except Exception:
        return "error"
    cells = 0
    try:
        for si, sheet in enumerate(wb.sheets()):
            if si >= max_sheets:
                doc.truncated = True
                break
            doc.add("xls:sheet:%s:meta" % sheet.name, "sheet-meta",
                    "%s rows=%s cols=%s" % (sheet.name, sheet.nrows, sheet.ncols))
            for ri in range(sheet.nrows):
                values = []
                for ci in range(sheet.ncols):
                    if cells >= max_cells:
                        doc.truncated = True
                        break
                    cells += 1
                    value = sheet.cell_value(ri, ci)
                    values.append("" if value in (None, "") else str(value).replace("\t", " "))
                while values and values[-1] == "":
                    values.pop()
                if any(values):
                    doc.add("xls:%s:row:%d" % (sheet.name, ri + 1), "row", "\t".join(values))
                if cells >= max_cells:
                    break
            if cells >= max_cells:
                break
    finally:
        try:
            wb.release_resources()
        except Exception:
            pass
    return "ok"


def _pptx_shape(shape, doc: DocumentContent, slide_no: int, shape_no: int, depth=0) -> None:
    if depth > 4:
        return
    try:
        if getattr(shape, "has_table", False):
            for ri, row in enumerate(shape.table.rows):
                cells = [cell.text for cell in row.cells if cell.text]
                if cells:
                    doc.add("pptx:slide:%d:shape:%d:table:row:%d" %
                            (slide_no, shape_no, ri + 1), "table", "\t".join(cells))
        elif getattr(shape, "has_text_frame", False) and shape.text:
            doc.add("pptx:slide:%d:shape:%d" % (slide_no, shape_no), "text", shape.text)
    except Exception:
        pass
    try:
        if hasattr(shape, "shapes"):
            for ci, child in enumerate(shape.shapes):
                _pptx_shape(child, doc, slide_no, shape_no * 100 + ci + 1, depth + 1)
    except Exception:
        pass


def _extract_pptx(path: str, doc: DocumentContent, max_slides=200) -> str:
    if pptx is None:
        return "missing_library"
    try:
        prs = pptx.Presentation(path)
    except Exception:
        return "error"
    for si, slide in enumerate(prs.slides):
        if si >= max_slides:
            doc.truncated = True
            break
        for shi, shape in enumerate(slide.shapes):
            _pptx_shape(shape, doc, si + 1, shi + 1)
        try:
            notes = slide.notes_slide.notes_text_frame.text
            if notes:
                doc.add("pptx:slide:%d:notes" % (si + 1), "notes", notes)
        except Exception:
            pass
    for name, raw in _read_zip_xml(path, ["ppt/comments/comment1.xml"]):
        try:
            root = ET.fromstring(raw)
        except Exception:
            continue
        for i, node in enumerate(root.iter(A_NS + "t")):
            if node.text:
                doc.add("pptx:comment:%d" % (i + 1), "comment", node.text)
    return "ok"


def _ocr_pdf(path: str, doc: DocumentContent, lang: str, max_pages: int) -> str:
    if pytesseract is None or convert_from_path is None:
        return "ocr_unavailable"
    try:
        images = convert_from_path(path, dpi=200, first_page=1, last_page=max_pages)
    except Exception:
        return "ocr_error"
    for i, image in enumerate(images):
        try:
            text = pytesseract.image_to_string(image, lang=lang)
        except Exception:
            try:
                text = pytesseract.image_to_string(image, lang="eng")
            except Exception:
                text = ""
        if text and text.strip():
            doc.add("pdf:page:%d:ocr" % (i + 1), "page", text)
            doc.metadata["ocr"] = "true"
    return "ok"


def _extract_pdf(path: str, doc: DocumentContent, ocr=False, ocr_lang="eng",
                 max_pages=200) -> str:
    if pdfplumber is None:
        return "missing_library"
    try:
        with pdfplumber.open(path) as pdf:
            for k, v in (pdf.metadata or {}).items():
                doc.add_meta("pdf:%s" % k, v)
            pages = pdf.pages[:max_pages]
            if len(pdf.pages) > max_pages:
                doc.truncated = True
            empty_pages = 0
            for i, page in enumerate(pages):
                try:
                    text = page.extract_text() or ""
                except Exception:
                    text = ""
                if text.strip():
                    doc.add("pdf:page:%d" % (i + 1), "page", text)
                else:
                    empty_pages += 1
            if ocr and empty_pages:
                _ocr_pdf(path, doc, ocr_lang, min(max_pages, len(pages)))
    except Exception:
        return "encrypted_or_error"
    return "ok"


def _extract_odf(path: str, doc: DocumentContent) -> str:
    found = _read_zip_xml(path, ["content.xml"])
    if not found:
        return "error"
    raw = found[0][1]
    try:
        root = ET.fromstring(raw)
    except Exception:
        return "error"
    parts = []
    for node in root.iter():
        if node.tag in (ODF_TEXT_NS + "p", ODF_TEXT_NS + "h"):
            text = "".join(node.itertext())
            if text.strip():
                parts.append(text)
        elif node.tag == ODF_TABLE_NS + "table-cell":
            text = "".join(node.itertext())
            if text.strip():
                parts.append(text)
    if parts:
        doc.add("odf:content", "content", "\n".join(parts))
    return "ok"


def _extract_eml(path: str, doc: DocumentContent) -> str:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_ZIP_ENTRY)
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception:
        return "error"
    for header in ("From", "To", "Cc", "Bcc", "Subject", "Date"):
        value = msg.get(header)
        if value:
            doc.add("eml:header:%s" % header.lower(), "header", "%s: %s" % (header, value))
    for i, part in enumerate(msg.walk()):
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except Exception:
                continue
            if ctype == "text/html":
                body = _strip_html(body)
            if body and body.strip():
                doc.add("eml:body:%d" % (i + 1), "body", body)
        elif part.get_filename():
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            ext = _ext(filename)
            if ext in TEXT_EXTS and len(payload) <= MAX_ZIP_ENTRY:
                doc.add("eml:attachment:%s" % filename, "attachment",
                        _decode_bytes(payload))
    return "ok"


def _extract_rtf(path: str, doc: DocumentContent) -> str:
    try:
        raw = open(path, "rb").read(MAX_ZIP_ENTRY)
    except Exception:
        return "error"
    text = _strip_rtf(_decode_bytes(raw))
    doc.add("rtf:content", "content", text)
    return "ok"


def _extract_legacy(path: str, doc: DocumentContent, ext: str,
                    allow_external_tools: bool = False) -> str:
    # Optional: antiword for .doc, catppt for .ppt, or LibreOffice for both.
    # Off unless allow_external_tools: an untrusted file is then handed to
    # another program.
    if not allow_external_tools:
        return "unsupported"
    tool = None
    if ext == ".doc" and shutil.which("antiword"):
        tool = ["antiword", path]
    elif ext == ".ppt" and shutil.which("catppt"):
        tool = ["catppt", path]
    elif shutil.which("soffice"):
        outdir = tempfile.mkdtemp(prefix="cakra-doc-")
        try:
            subprocess.run(["soffice", "--headless", "--convert-to", "txt",
                            "--outdir", outdir, path],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=25, check=False)
            target = os.path.join(outdir, os.path.splitext(os.path.basename(path))[0] + ".txt")
            if os.path.exists(target):
                data = open(target, "rb").read(MAX_ZIP_ENTRY)
                doc.add("legacy:txt", "content", _decode_bytes(data))
                return "ok"
        except Exception:
            pass
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
    if not tool:
        return "unsupported"
    try:
        result = subprocess.run(tool, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=25, check=False)
        doc.add("legacy:content", "content", _decode_bytes(result.stdout))
        return "ok"
    except Exception:
        return "error"


def _extract_archive(path: str, doc: DocumentContent, max_bytes: int,
                     ocr: bool, ocr_lang: str, depth=0) -> str:
    if depth > 2:
        return "nested_archive"
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()[:MAX_ZIP_ENTRIES]
            total = 0
            for info in infos:
                if info.is_dir():
                    continue
                if info.file_size > MAX_ZIP_ENTRY:
                    doc.truncated = True
                    continue
                if total + info.file_size > MAX_ZIP_TOTAL:
                    doc.truncated = True
                    break
                name = info.filename
                ext = _ext(name)
                dotfile = os.path.basename(name).lower() in DOTFILE_NAMES
                if not dotfile and ext not in ARCHIVE_MEMBER_EXTS:
                    continue
                try:
                    payload = zf.read(info)
                except Exception:
                    continue
                total += len(payload)
                if ext in TEXT_EXTS or os.path.basename(name).lower() in DOTFILE_NAMES:
                    doc.add("zip:%s" % name, "archive-member", _decode_bytes(payload))
                elif ext == ".rtf":
                    doc.add("zip:%s" % name, "archive-member", _strip_rtf(_decode_bytes(payload)))
                elif ext == ".eml":
                    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".eml")
                    try:
                        tmp.write(payload); tmp.close()
                        sub = DocumentContent(document_type="eml")
                        if _extract_eml(tmp.name, sub) == "ok":
                            for seg in sub.segments:
                                doc.add("zip:%s:%s" % (name, seg.location), seg.kind, seg.text)
                    finally:
                        try: os.unlink(tmp.name)
                        except Exception: pass
                elif ext in OFFICE_EXTS:
                    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=ext)
                    try:
                        tmp.write(payload); tmp.close()
                        sub = extract_document(tmp.name, max_bytes=max_bytes,
                                               ocr=False, ocr_lang=ocr_lang)
                        if sub and sub.text:
                            for seg in sub.segments:
                                doc.add("zip:%s:%s" % (name, seg.location), seg.kind, seg.text)
                            if sub.truncated:
                                doc.truncated = True
                    finally:
                        try: os.unlink(tmp.name)
                        except Exception: pass
    except Exception:
        return "error"
    return "ok"


def extract_document(path: str, max_bytes: int = 8 * 1024 * 1024,
                     ocr: bool = False, ocr_lang: str = "eng",
                     max_pages: int = 200, max_sheets: int = 100,
                     max_cells: int = 250000, max_slides: int = 200,
                     allow_external_tools: bool = False) -> DocumentContent:
    """Extract a document into bounded text segments. Never raises on bad input.

    OCR and the legacy .doc/.ppt converters start other programs; both stay off
    unless allow_external_tools=True (and ocr=True for OCR)."""
    ocr = bool(ocr and allow_external_tools)
    doc = DocumentContent()
    try:
        if not path or not os.path.isfile(path):
            doc.status = "not_file"
            return doc
        size = os.path.getsize(path)
        doc.metadata["size"] = str(size)
        if size > max_bytes:
            doc.status = "too_large"
            return doc
        ext = _ext(path)
        known = (TEXT_EXTS | OFFICE_EXTS | ARCHIVE_EXTS |
                 {".xls", ".doc", ".ppt", ".eml"})
        sniffed = sniff_extension(path)
        # Office terenkripsi disimpan sebagai OLE2 walau ekstensinya .docx/.xlsx/.pptx.
        # Tandai eksplisit supaya policy bisa fail-closed, bukan salah kira legacy .doc.
        if sniffed == ".doc" and ext in (".docx", ".docm", ".xlsx", ".xlsm",
                                         ".pptx", ".pptm"):
            doc.document_type = ext or "file"
            doc.status = "encrypted_or_error"
            return doc
        if ext not in known and os.path.basename(path).lower() not in DOTFILE_NAMES:
            if sniffed:
                ext = sniffed
        doc.document_type = ext or "file"
        if ext in ZIP_CONTAINER_EXTS:
            guard = zip_guard(path)
            if guard != "ok":
                doc.status = guard
                return doc
        if ext in TEXT_EXTS or os.path.basename(path).lower() in DOTFILE_NAMES:
            with open(path, "rb") as fh:
                raw = fh.read(max_bytes)
            text = _decode_bytes(raw)
            if ext in (".html", ".htm"):
                text = _strip_html(text)
            doc.add("file:1", "text", text)
            doc.status = "ok"
        elif ext in (".docx", ".docm"):
            status = _extract_docx(path, doc)
            if status != "ok":
                status = _extract_docx_fallback(path, doc)
            doc.status = status
        elif ext in (".xlsx", ".xlsm"):
            doc.status = _extract_xlsx(path, doc, max_sheets=max_sheets, max_cells=max_cells)
        elif ext == ".xls":
            doc.status = _extract_xls(path, doc, max_sheets=max_sheets, max_cells=max_cells)
        elif ext in (".pptx", ".pptm"):
            doc.status = _extract_pptx(path, doc, max_slides=max_slides)
        elif ext == ".pdf":
            doc.status = _extract_pdf(path, doc, ocr=ocr, ocr_lang=ocr_lang,
                                      max_pages=max_pages)
        elif ext in (".odt", ".ods", ".odp"):
            doc.status = _extract_odf(path, doc)
        elif ext == ".rtf":
            doc.status = _extract_rtf(path, doc)
        elif ext == ".eml":
            doc.status = _extract_eml(path, doc)
        elif ext in (".doc", ".ppt"):
            doc.status = _extract_legacy(path, doc, ext, allow_external_tools)
        elif ext in ARCHIVE_EXTS:
            doc.status = _extract_archive(path, doc, max_bytes, ocr, ocr_lang)
        else:
            doc.status = "unsupported"
        if not doc.text and doc.status == "ok":
            doc.status = "no_text"
        return doc
    except Exception:
        doc.status = "error"
        return doc
