"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("node:zlib");
const X = require("../src/extract.js");
const D = require("../src/detect.js");

// minimal ZIP writer for the test (deflate or store)
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (const b of buf) { c = (crc ^ b) & 0xff; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; }
  return (crc ^ 0xffffffff) >>> 0;
}
function zip(files, store) {
  const locals = [], centrals = [];
  let off = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = Buffer.from(text), data = store ? raw : zlib.deflateRawSync(raw), n = Buffer.from(name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(store ? 0 : 8, 8);
    lh.writeUInt32LE(crc32(raw), 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(n.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(store ? 0 : 8, 10);
    ch.writeUInt32LE(crc32(raw), 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(off, 42);
    locals.push(lh, n, data); centrals.push(ch, n);
    off += 30 + n.length + data.length;
  }
  const cd = Buffer.concat(centrals), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(centrals.length / 2, 8); end.writeUInt16LE(centrals.length / 2, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return new Uint8Array(Buffer.concat([...locals, cd, end]));
}

const NIK = "3201011205900001";

test("file kinds", () => {
  assert.equal(X.kind("nasabah.CSV"), "text");
  assert.equal(X.kind("payroll.xlsx"), "office");
  assert.equal(X.kind("surat.docx"), "office");
  assert.equal(X.kind("foto.jpg"), "");
  assert.equal(X.kind("arsip.zip"), "");
});

test("xlsx shared strings are read", async () => {
  const bytes = zip({
    "[Content_Types].xml": "<Types/>",
    "xl/sharedStrings.xml": `<sst><si><t>Nama</t></si><si><t>NIK</t></si><si><t>Budi &amp; Ani</t></si><si><t>${NIK}</t></si></sst>`,
    "xl/worksheets/sheet1.xml": "<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c><v>12500000</v></c></row></sheetData></worksheet>",
  });
  const text = await X.fileText("payroll.xlsx", bytes);
  assert.match(text, /Budi & Ani/);
  assert.deepEqual(D.inspect(text).validators, ["nik"]);
});

test("docx body, stored without compression", async () => {
  const bytes = zip({ "word/document.xml": "<w:document><w:body><w:p><w:r><w:t>password: Kantor#2026Baru</w:t></w:r></w:p></w:body></w:document>" }, true);
  assert.deepEqual(D.inspect(await X.fileText("akun.docx", bytes)).validators, ["password"]);
});

test("broken or foreign files give no text, no error", async () => {
  assert.equal(await X.fileText("rusak.xlsx", new Uint8Array([1, 2, 3, 4])), "");
  assert.equal(await X.fileText("foto.png", new Uint8Array(100)), "");
});

test("csv text", async () => {
  const t = await X.fileText("nasabah.csv", new TextEncoder().encode("nama,nik\nBudi," + NIK + "\n"));
  assert.equal(D.inspect(t).match_count, 1);
});
