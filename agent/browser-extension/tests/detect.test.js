// node --test tests/   (Node 18+). Made-up numbers only.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const D = require("../src/detect.js");

// valid: province 32, birth 12-05-1990 / woman 52-05-1990
const NIK = "3201011205900001";
const NIK_W = "3201015205900002";
// Luhn-valid, not a published test number
const CARD = "4532015112830366";

test("NIK needs province and real birth date", () => {
  assert.equal(D.nikValid(NIK), true);
  assert.equal(D.nikValid(NIK_W), true);
  assert.equal(D.nikValid("9901011205900001"), false, "unknown province");
  assert.equal(D.nikValid("3201013205900001"), false, "day 32");
  assert.equal(D.nikValid("3201013102900001"), false, "31 February");
  assert.equal(D.nikValid("3201011213900001"), false, "month 13");
  assert.equal(D.nikValid("320101120590001"), false, "15 digits");
});

test("NIK in text, masked", () => {
  const r = D.inspect("Data nasabah: " + NIK + ", " + NIK_W + "; nomor 1234567890123456");
  assert.deepEqual(r.validators, ["nik"]);
  assert.equal(r.match_count, 2);
  assert.equal(r.data_class, "PII");
  assert.ok(!r.evidence.includes(NIK) && !r.evidence.includes(NIK_W), r.evidence);
  assert.match(r.evidence, /^nik x2: 3201\*{10}01, 3201\*{10}02$/);
});

test("17+ digits are not a NIK", () => {
  assert.equal(D.inspect("ref " + NIK + "9").hit, false);
});

test("card: Luhn, not test card, not uniform, not a NIK", () => {
  assert.equal(D.inspect("kartu " + CARD).validators[0], "kartu_kredit");
  assert.equal(D.inspect("kartu 4532 0151 1283 0366").validators[0], "kartu_kredit");
  assert.equal(D.inspect("kartu 4532015112830367").hit, false, "Luhn fails");
  assert.equal(D.inspect("kartu 4111111111111111").hit, false, "test card");
  assert.equal(D.inspect("kartu 0000000000000000").hit, false, "uniform");
  const r = D.inspect(NIK);
  assert.deepEqual(r.validators, ["nik"], "a valid NIK is never also a card");
  assert.equal(D.mask("kartu_kredit", CARD), "4532 **** **** 0366");
});

test("NPWP dotted format", () => {
  const r = D.inspect("NPWP 01.234.567.8-901.000");
  assert.deepEqual(r.validators, ["npwp"]);
  assert.ok(!r.evidence.includes("234.567"));
});

test("password only when the value is strong", () => {
  const r = D.inspect("login budi password: Kantor#2026Baru");
  assert.deepEqual(r.validators, ["password"]);
  assert.equal(r.data_class, "CREDENTIAL");
  assert.ok(!r.evidence.includes("Kantor"), r.evidence);
  assert.equal(D.inspect("password: changeme").hit, false);
  assert.equal(D.inspect("password=abc12345").hit, false, "too weak");
  assert.equal(D.inspect("lupa password ya").hit, false);
});

test("AWS key and private key", () => {
  assert.deepEqual(D.inspect("AKIAQ3EGRT7VWXYZ1234").validators, ["aws_key"]);
  assert.equal(D.inspect("AKIAIOSFODNN7EXAMPLE").hit, false, "documentation key");
  const r = D.inspect("-----BEGIN RSA PRIVATE KEY-----\nMIIE...");
  assert.deepEqual(r.validators, ["private_key"]);
  assert.ok(!r.evidence.includes("MIIE"));
});

test("data class picks the highest", () => {
  const r = D.inspect(NIK + " " + CARD + " pwd=Rahasia!2026xx");
  assert.deepEqual(r.validators.sort(), ["kartu_kredit", "nik", "password"]);
  assert.equal(r.data_class, "CREDENTIAL");
  assert.ok(r.evidence.length <= 400);
});

test("ordinary text is quiet", () => {
  for (const t of ["Rapat jam 10, ruang 3", "Invoice 2026-12-12 total 1.250.000",
    "telp 081234567890", "tracking 1Z999AA10123456784", ""]) {
    assert.equal(D.inspect(t).hit, false, t);
  }
});

test("samples are capped", () => {
  const many = Array.from({ length: 20 }, (_, i) => "32010112059" + String(i).padStart(5, "0")).join(" ");
  const r = D.inspect(many);
  assert.equal(r.match_count, 20);
  assert.equal((r.evidence.match(/\*{10}/g) || []).length, 3);
});
