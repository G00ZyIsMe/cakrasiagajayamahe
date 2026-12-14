"""CAKRA-55: the gate runner itself (tools/gates.py).

Run from the project root:
    python3 -m server.core.tests.test_cakra55_gates
Gate 2 runs in a subprocess per case (it boots the panel on a temp DATA_DIR).
All test documents are synthetic and live in temp dirs.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import gates  # noqa: E402

NIK = "3201011505900001"
TMP = Path(tmpdir(prefix="cakra55-gates-"))


class Skip(Exception):
    pass


def _run(*argv, env=None) -> tuple[int, str, dict]:
    out = Path(tmpdir(prefix="art-"))
    gate = argv[0]
    e = dict(os.environ, PYTHONPATH=str(ROOT))
    e.pop("CAKRA_GATE_DATASET", None)
    e.update(env or {})
    p = subprocess.run([sys.executable, str(ROOT / "tools" / "gates.py"), *argv, "--out",
                        str(out)], cwd=str(ROOT), env=e, capture_output=True, text=True,
                       timeout=600)
    art = out / ("%s.json" % gate)
    data = json.loads(art.read_text("utf-8")) if art.exists() else {}
    if art.exists():
        assert (out / ("%s.txt" % gate)).exists(), "text summary next to the JSON"
    return p.returncode, p.stdout + p.stderr, data


def _dataset(files: dict) -> Path:
    d = Path(tmpdir(prefix="ds-"))
    for name, text in files.items():
        (d / name).write_text(text, "utf-8")
    return d


def test_labels_from_file_names() -> None:
    assert gates.derive_label("negative.docx") == "neg"
    assert gates.derive_label("Negative-2.xlsx") == "neg"
    assert gates.derive_label("ktp.docx") == "pos" and gates.derive_label("neg.txt") == "pos"
    d = _dataset({"a.txt": "x", "negative_b.txt": "y", "_make.py": "print(1)",
                  ".hidden": "z", "tool.py": "1"})
    names = [p.name for p in gates.dataset_files(d)]
    assert names == ["a.txt", "negative_b.txt"], names
    labels = gates.write_labels(d)
    assert [(f["file"], f["label"]) for f in labels["files"]] == [("a.txt", "pos"),
                                                                 ("negative_b.txt", "neg")]
    assert (d / gates.LABELS_NAME).exists()
    assert gates.dataset_files(d) == [d / "a.txt", d / "negative_b.txt"], "labels file ignored"
    (d / "a.txt").write_text("changed", "utf-8")
    (d / "c.txt").write_text("new", "utf-8")
    _l, notes = gates.load_labels(d)
    assert any("changed" in n for n in notes) and any("unlabelled" in n for n in notes), notes


def test_golden_hash_is_stable_and_sees_changes() -> None:
    a, b = gates.golden_hash(), gates.golden_hash()
    assert a == b and len(a["sha256"]) == 64
    base = json.loads((gates.GOLDEN / "recall_baseline.json").read_text("utf-8"))
    assert base["golden_sha256"] == a["sha256"], \
        "golden set changed without tools/gates.py freeze-baseline"
    copy = TMP / "golden"
    shutil.copytree(gates.GOLDEN, copy)
    old = (gates.SAMPLES, gates.MANIFEST)
    try:
        gates.SAMPLES, gates.MANIFEST = copy / "samples", copy / "manifest.json"
        assert gates.golden_hash() == a
        (copy / "samples" / "notulen.txt").write_text("diubah\n", "utf-8")
        assert gates.golden_hash()["sha256"] != a["sha256"], "edited sample"
        shutil.copy2(gates.GOLDEN / "samples" / "notulen.txt", copy / "samples" / "notulen.txt")
        assert gates.golden_hash() == a
        (copy / "samples" / "baru.txt").write_text("x", "utf-8")
        assert gates.golden_hash()["sha256"] != a["sha256"], "added sample"
    finally:
        gates.SAMPLES, gates.MANIFEST = old


def test_known_fps_are_golden_negatives() -> None:
    known = json.loads(gates.KNOWN_FPS.read_text("utf-8"))
    manifest = {m["file"]: m for m in json.loads(gates.MANIFEST.read_text("utf-8"))}
    assert len(known) >= 10, "the FP matrix cases"
    for k in known:
        assert manifest[k["file"]]["label"] == "neg", k
        assert k.get("why"), k


def test_gate2_passes_on_golden_and_dataset() -> None:
    ds = _dataset({"surat.txt": "Nama: Andi\nNIK: %s\n" % NIK,
                   "negative_notulen.txt": "Notulen rapat, email user@example.com\n"})
    code, out, art = _run("gate2", "--dataset", str(ds))
    assert code == 0, out
    assert art["passed"] and art["golden_set"]["locked"], art["failures"]
    assert art["golden_set"]["version_sha256"] == gates.golden_hash()["sha256"]
    m = art["metrics"]
    assert m["dataset"]["tp"] == 1 and m["dataset"]["tn"] == 1, m
    assert m["all"]["precision"] >= 0.95 and m["all"]["fp_per_1000"] < 5, m
    assert art["confidence"]["min_score"] >= 0.90 and art["confidence"]["strong"] >= 1
    dash = art["dashboard"]
    assert dash["events_sent"] == dash["events_accepted"] == m["all"]["tp"] + m["all"]["fp"]
    assert "PASS_STRONG" in dash["codes_api"] and not dash["missing_in_api"], dash
    assert (ds / gates.LABELS_NAME).exists(), "labels written next to the dataset"
    assert NIK not in json.dumps(art), "no raw values in the artifact"


def test_gate2_fails_when_a_known_fp_comes_back() -> None:
    ds = _dataset({"negative_formulir.txt": "Nama: Andi\nNIK: %s\n" % NIK})
    code, out, art = _run("gate2", "--dataset", str(ds))
    assert code == 1, out
    joined = " ".join(art["failures"])
    assert "known FPs detected again" in joined and "dataset/negative_formulir.txt" in joined, \
        art["failures"]


def test_gate2_fails_when_golden_set_changed_without_baseline() -> None:
    base = json.loads((gates.GOLDEN / "recall_baseline.json").read_text("utf-8"))
    fake = TMP / "baseline.json"
    fake.write_text(json.dumps(dict(base, golden_sha256="0" * 64)), "utf-8")
    code, out, art = _run("gate2", env={"CAKRA_GATE_BASELINE": str(fake)})
    assert code == 1 and "golden set changed" in " ".join(art["failures"]), out
    assert art["golden_set"]["locked"] is False
    fake.write_text(json.dumps(dict(base, recall=1.01)), "utf-8")
    code, out, art = _run("gate2", env={"CAKRA_GATE_BASELINE": str(fake)})
    assert code == 1 and "golden recall 1.0000 < frozen baseline 1.0100" in " ".join(
        art["failures"]), out


def test_gate2_require_dataset() -> None:
    code, out, art = _run("gate2", "--require-dataset")
    assert code == 1 and "no test dataset" in " ".join(art["failures"]), out


def test_dataset_baseline_in_labels_file() -> None:
    ds = _dataset({"surat.txt": "Nama: Andi\nNIK: %s\n" % NIK,
                   "memo.txt": "Memo internal tanpa data pribadi\n"})
    gates.write_labels(ds, {"recall": 1.0})
    code, out, art = _run("gate2", "--dataset", str(ds))
    assert code == 1 and "dataset recall 0.5000 < dataset baseline 1.0000" in \
        " ".join(art["failures"]), out


def test_out_dir_default_and_env() -> None:
    old = os.environ.pop("CAKRA_GATE_OUT", None)
    try:
        os.environ["CAKRA_GATE_OUT"] = str(TMP / "env-out")
        p = gates.out_dir(None, "gate1")
        assert p.parent == TMP / "env-out" and p.name.endswith("-gate1"), p
        p = gates.out_dir(str(TMP / "exact"), "gate2")
        assert p == TMP / "exact", p
    finally:
        os.environ.pop("CAKRA_GATE_OUT", None)
        if old is not None:
            os.environ["CAKRA_GATE_OUT"] = old
    gi = (ROOT / ".gitignore").read_text("utf-8").splitlines()
    assert "reports/" in gi, "reports/gates/ stays out of git"


def main() -> int:
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        out = io.StringIO()
        old = sys.stdout
        try:
            sys.stdout = out
            fn()
            sys.stdout = old
            print("PASS", name)
        except Skip as exc:
            sys.stdout = old
            print("SKIP", name, "->", exc)
        except AssertionError as exc:
            sys.stdout = old
            failed += 1
            print("FAIL", name, "line", traceback.extract_tb(exc.__traceback__)[-1].lineno,
                  "->", str(exc)[:2000])
        except Exception as exc:  # noqa: BLE001
            sys.stdout = old
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
            traceback.print_exc()
    shutil.rmtree(TMP, ignore_errors=True)
    print("%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
