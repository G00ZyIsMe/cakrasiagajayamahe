/*
 * Text out of a file the employee attaches, for the detectors. No libraries:
 *   - plain text types are decoded as UTF-8;
 *   - xlsx, docx and pptx are ZIP files: the XML parts that hold the text are
 *     inflated with DecompressionStream("deflate-raw") and the tags removed.
 * Anything else (pdf, images, zip, old .xls) is not read; the event still goes out
 * with name, size and hash.
 */
(function (root) {
  "use strict";

  var TEXT_EXT = /\.(txt|csv|tsv|json|xml|log|md|html?|sql|ini|conf|cfg|env|yml|yaml|properties|vcf|eml)$/i;
  var OFFICE_EXT = /\.(xlsx|xlsm|docx|docm|pptx)$/i;
  var OFFICE_PARTS = /^(xl\/sharedStrings\.xml|xl\/worksheets\/sheet\d+\.xml|word\/document\.xml|word\/(header|footer)\d*\.xml|ppt\/slides\/slide\d+\.xml)$/;
  var MAX_OUT = 4 * 1024 * 1024;     // text handed to the detectors
  var MAX_PART = 16 * 1024 * 1024;   // one inflated XML part

  function kind(name) {
    if (TEXT_EXT.test(name)) return "text";
    if (OFFICE_EXT.test(name)) return "office";
    return "";
  }

  function u16(b, o) { return b[o] | (b[o + 1] << 8); }
  function u32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

  /** Central directory entries of a ZIP: [{name, method, csize, usize, offset}]. */
  function zipEntries(bytes) {
    var b = bytes, eocd = -1;
    for (var i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) {
      if (u32(b, i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return [];
    var count = u16(b, eocd + 10), off = u32(b, eocd + 16), out = [];
    var dec = new TextDecoder("utf-8");
    for (var n = 0; n < count && off + 46 <= b.length; n++) {
      if (u32(b, off) !== 0x02014b50) break;
      var nameLen = u16(b, off + 28), extraLen = u16(b, off + 30), commentLen = u16(b, off + 32);
      out.push({
        name: dec.decode(b.subarray(off + 46, off + 46 + nameLen)),
        method: u16(b, off + 10), csize: u32(b, off + 20), usize: u32(b, off + 24),
        offset: u32(b, off + 42)
      });
      off += 46 + nameLen + extraLen + commentLen;
    }
    return out;
  }

  async function inflateRaw(data) {
    var stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    var reader = stream.getReader(), chunks = [], total = 0;
    for (;;) {
      var r = await reader.read();
      if (r.done) break;
      total += r.value.length;
      if (total > MAX_PART) { await reader.cancel(); break; }
      chunks.push(r.value);
    }
    var out = new Uint8Array(Math.min(total, MAX_PART)), pos = 0;
    for (var i = 0; i < chunks.length && pos < out.length; i++) {
      var c = chunks[i].subarray(0, out.length - pos);
      out.set(c, pos); pos += c.length;
    }
    return out;
  }

  async function entryBytes(b, e) {
    var lh = e.offset;
    if (u32(b, lh) !== 0x04034b50) return null;
    var start = lh + 30 + u16(b, lh + 26) + u16(b, lh + 28);
    var data = b.subarray(start, start + e.csize);
    if (e.method === 0) return data;
    if (e.method === 8) return inflateRaw(data);
    return null;
  }

  function xmlText(xml) {
    return xml
      .replace(/<\/(w:p|a:p|row|si)>/g, "\n")
      .replace(/<\/(c|w:t|a:t|t|v)>/g, " ")
      .replace(/<[^>]+>/g, "")
      .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, "\"")
      .replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  }

  /** Text of an Office file given as bytes, or "" when it is not readable. */
  async function officeText(bytes) {
    var dec = new TextDecoder("utf-8"), out = "";
    var entries = zipEntries(bytes).filter(function (e) { return OFFICE_PARTS.test(e.name); });
    for (var i = 0; i < entries.length && out.length < MAX_OUT; i++) {
      try {
        var raw = await entryBytes(bytes, entries[i]);
        if (raw) out += xmlText(dec.decode(raw)) + "\n";
      } catch (e) { /* one broken part does not hide the others */ }
    }
    return out.slice(0, MAX_OUT);
  }

  /** Text of a file (name + bytes) for the detectors; "" when the type is not read. */
  async function fileText(name, bytes) {
    var k = kind(name);
    if (k === "text") return new TextDecoder("utf-8").decode(bytes.subarray(0, MAX_OUT));
    if (k === "office") return officeText(bytes);
    return "";
  }

  var api = { kind: kind, zipEntries: zipEntries, officeText: officeText, fileText: fileText, xmlText: xmlText };
  root.CakraExtract = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
