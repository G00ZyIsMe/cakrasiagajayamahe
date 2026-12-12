/*
 * Sensitive data detectors for the Cakra browser extension.
 *
 * Same rules as the Python agent (agent/python/dlp_agent.py, ContentInspector):
 *   nik           16 digits, known province code, real birth date (day + 40 for women)
 *   kartu_kredit  13-19 digits, Luhn, not a known test card, not one repeated digit,
 *                 not inside a valid NIK
 *   npwp          99.999.999.9-999.999
 *   password      "password|passwd|pwd = value" where the value is strong
 *                 (>= 10 chars, 3 character classes, not a placeholder)
 *   aws_key       AKIA + 16, not the documentation example
 *   private_key   PEM private key header
 *
 * The raw value never leaves this file: callers get the type, a count and a masked
 * sample. Loaded as a classic script (content script) and by node (tests).
 */
(function (root) {
  "use strict";

  var NIK_PROVINCES = {
    11: 1, 12: 1, 13: 1, 14: 1, 15: 1, 16: 1, 17: 1, 18: 1, 19: 1, 21: 1, 31: 1, 32: 1,
    33: 1, 34: 1, 35: 1, 36: 1, 51: 1, 52: 1, 53: 1, 61: 1, 62: 1, 63: 1, 64: 1, 65: 1,
    71: 1, 72: 1, 73: 1, 74: 1, 75: 1, 76: 1, 81: 1, 82: 1, 91: 1, 92: 1, 93: 1, 94: 1
  };
  var TEST_CARDS = {
    "4111111111111111": 1, "4012888888881881": 1, "4222222222222": 1,
    "5555555555554444": 1, "5105105105105100": 1, "378282246310005": 1,
    "371449635398431": 1, "6011111111111117": 1, "30569309025904": 1,
    "3530111333300000": 1, "4000000000000002": 1, "4000000000000000000": 1,
    "0000000000000000": 1
  };
  var WEAK = { changeme: 1, password: 1, admin: 1, "123456": 1, qwerty: 1, letmein: 1, xxx: 1, test: 1 };
  var DATA_CLASS = {
    nik: "PII", npwp: "PII", kartu_kredit: "PCI",
    password: "CREDENTIAL", aws_key: "CREDENTIAL", private_key: "CREDENTIAL"
  };
  // Highest first: the event carries one data class.
  var CLASS_RANK = ["CREDENTIAL", "PCI", "PII"];
  var MAX_TEXT = 4 * 1024 * 1024;
  var MAX_SAMPLES = 3;

  function nikValid(d) {
    if (!/^\d{16}$/.test(d)) return false;
    if (!NIK_PROVINCES[+d.slice(0, 2)]) return false;
    var day = +d.slice(6, 8), month = +d.slice(8, 10), yy = +d.slice(10, 12);
    if (day > 40) day -= 40;
    if (day < 1 || day > 31 || month < 1 || month > 12) return false;
    var year = yy < 30 ? 2000 + yy : 1900 + yy;
    var dt = new Date(Date.UTC(year, month - 1, day));
    return dt.getUTCMonth() === month - 1 && dt.getUTCDate() === day;
  }

  function luhnValid(d) {
    if (d.length < 13) return false;
    var sum = 0, parity = d.length % 2;
    for (var i = 0; i < d.length; i++) {
      var n = d.charCodeAt(i) - 48;
      if (i % 2 === parity) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function cardValid(d) {
    if (!d || d.length < 13 || d.length > 19) return false;
    if (TEST_CARDS[d]) return false;
    if (/^(\d)\1+$/.test(d)) return false;
    return luhnValid(d);
  }

  function awsValid(t) {
    return /^AKIA[0-9A-Z]{16}$/.test(t) && !/EXAMPLE$/.test(t);
  }

  function passwordStrong(val) {
    if (!val || WEAK[val.toLowerCase()] || val.length < 8) return false;
    var classes = (/[a-z]/.test(val) ? 1 : 0) + (/[A-Z]/.test(val) ? 1 : 0) +
      (/\d/.test(val) ? 1 : 0) + (/[^a-zA-Z0-9]/.test(val) ? 1 : 0);
    return val.length >= 10 && classes >= 3;
  }

  // ── masking: never more than a few characters of the value ───────────────
  function stars(n) { return new Array(Math.max(0, n) + 1).join("*"); }

  function mask(type, value) {
    var v = String(value || "");
    switch (type) {
      case "nik": return v.slice(0, 4) + stars(10) + v.slice(-2);
      case "kartu_kredit": return v.slice(0, 4) + " **** **** " + v.slice(-4);
      case "npwp": return v.slice(0, 2) + ".***.***.*-***." + v.slice(-3);
      case "aws_key": return "AKIA" + stars(14) + v.slice(-2);
      case "private_key": return "-----BEGIN PRIVATE KEY----- (isi disembunyikan)";
      case "password": return v + "=" + stars(8);  // v is the key name, not the secret
      default: return stars(8);
    }
  }

  function add(found, type, sample) {
    var f = found[type] || (found[type] = { count: 0, samples: [] });
    f.count++;
    if (f.samples.length < MAX_SAMPLES && f.samples.indexOf(sample) < 0) f.samples.push(sample);
  }

  /** {type: {count, samples[masked]}} of everything that passed its validator. */
  function scan(text) {
    var s = String(text || "");
    if (s.length > MAX_TEXT) s = s.slice(0, MAX_TEXT);
    var found = {}, m, nikSpans = [];

    var reNik = /(^|[^\d])(\d{16})(?!\d)/g;
    while ((m = reNik.exec(s))) {
      var start = m.index + m[1].length;
      if (nikValid(m[2])) {
        add(found, "nik", mask("nik", m[2]));
        nikSpans.push([start, start + 16]);
      }
    }

    var reCard = /(^|[^\d])((?:\d[ -]?){12,18}\d)(?!\d)/g;
    while ((m = reCard.exec(s))) {
      var cs = m.index + m[1].length, digits = m[2].replace(/\D/g, "");
      var inNik = nikSpans.some(function (sp) { return cs >= sp[0] && cs < sp[1]; });
      if (!inNik && cardValid(digits)) add(found, "kartu_kredit", mask("kartu_kredit", digits));
    }

    var reNpwp = /\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b/g;
    while ((m = reNpwp.exec(s))) add(found, "npwp", mask("npwp", m[0]));

    var reAws = /\bAKIA[0-9A-Z]{16}\b/g;
    while ((m = reAws.exec(s))) if (awsValid(m[0])) add(found, "aws_key", mask("aws_key", m[0]));

    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(s)) add(found, "private_key", mask("private_key", ""));

    var rePwd = /(password|passwd|pwd)\s*[:=]\s*(\S+)/gi;
    while ((m = rePwd.exec(s))) {
      if (passwordStrong(m[2])) add(found, "password", mask("password", m[1].toLowerCase()));
    }
    return found;
  }

  /** What an event needs: validators, match_count, data_class, evidence (masked). */
  function inspect(text) {
    var found = scan(text);
    var validators = Object.keys(found);
    var count = 0, parts = [], classes = {};
    validators.forEach(function (t) {
      count += found[t].count;
      classes[DATA_CLASS[t]] = 1;
      parts.push(t + " x" + found[t].count + ": " + found[t].samples.join(", "));
    });
    var dataClass = "";
    for (var i = 0; i < CLASS_RANK.length; i++) if (classes[CLASS_RANK[i]]) { dataClass = CLASS_RANK[i]; break; }
    return {
      hit: validators.length > 0,
      validators: validators,
      match_count: count,
      data_class: dataClass,
      evidence: parts.join("; ").slice(0, 400)
    };
  }

  var api = {
    scan: scan, inspect: inspect, mask: mask,
    nikValid: nikValid, cardValid: cardValid, luhnValid: luhnValid,
    passwordStrong: passwordStrong, DATA_CLASS: DATA_CLASS
  };
  root.CakraDetect = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
