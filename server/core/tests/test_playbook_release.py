"""Only the activated playbook version is enforced (P2), and the Windows agent
only takes rules signed with the pinned key (P3).

Run from the project root:
    python3 -m server.core.tests.test_playbook_release
The agent part needs PowerShell: "pwsh" on PATH or its path in PWSH.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
try:  # CAKRA-57: temp dirs removed on exit. A script run finds it in its own dir without
    from _tmpdirs import tmpdir  # noqa: E402  loading the server package (.env) too early
except ImportError:  # python -m server.core.tests.<name>
    from server.core.tests._tmpdirs import tmpdir  # noqa: E402
import time
from pathlib import Path

os.environ["DATA_DIR"] = tmpdir(prefix="garuda-playbook-release-")
os.environ["GARUDA_ADMIN_PASSWORD"] = "TestAdmin#2026"

from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from server.core import dlp, dlp_playbooks as pbs, events, siem  # noqa: E402

AGENT = Path(__file__).resolve().parents[3] / "agent/windows/CakraDlpAgent.ps1"


def _boot() -> None:
    for mod in (events, siem, dlp, pbs):
        mod.init_db()


def _rule(word: str) -> dict:
    return {"rule_type": "keyword", "name": word, "config": {"keywords": [word], "match": "any"}}


def _make(name: str, word: str, tenant: str) -> dict:
    return pbs.create_playbook({"name": name, "label": "L1", "mode": "block",
                                "rules": [_rule(word)]}, "t", tenant)


def _payload(tenant: str) -> dict:
    return json.loads(base64.b64decode(pbs.build_payload(tenant)["playbook_payload"]))


def test_draft_does_not_replace_active():
    pb = _make("A", "rahasia", "t1")
    pbs.activate(pb["id"], 1, "t", tenant="t1")
    pbs.update_playbook(pb["id"], {"name": "A2", "label": "L2", "mode": "warn",
                                   "rules": [_rule("draft")]}, "t", "t1")
    sent = _payload("t1")["playbooks"]
    assert len(sent) == 1, "versi aktif hilang karena ada draft"
    got = sent[0]
    assert (got["version"], got["mode"], got["name"], got["label"]) == (1, "block", "A", "L1"), got
    assert got["rules"][0]["name"] == "rahasia"
    hit = pbs.test_all_active(text="dokumen rahasia", tenant="t1")
    assert hit["matched"] and hit["results"][0]["version"] == 1, hit
    row = pbs.list_playbooks("t1")[0]
    assert (row["active_version"], row["current_version"]) == (1, 2), row
    assert (row["active_mode"], row["mode"]) == ("block", "warn"), row
    assert pbs.get_playbook(pb["id"])["mode"] == "warn"  # the editor shows the draft
    pbs.activate(pb["id"], 2, "t", tenant="t1")
    got = _payload("t1")["playbooks"][0]
    assert (got["version"], got["mode"], got["name"]) == (2, "warn", "A2"), got
    pbs.rollback(pb["id"], 1, "t", "t1")
    got = _payload("t1")["playbooks"][0]
    assert (got["version"], got["mode"], got["name"], got["label"]) == (3, "block", "A", "L1"), got
    pbs.archive(pb["id"], "t", "t1")
    assert _payload("t1")["playbooks"] == []


def test_old_versions_get_their_mode():
    pb = _make("Lama", "x", "t2")
    with events.db() as c:
        for col in ("name", "label", "mode"):
            c.execute("ALTER TABLE playbook_versions DROP COLUMN %s" % col)
    pbs.init_db()
    pbs.init_db()
    with events.db() as c:
        row = c.execute("SELECT name,label,mode FROM playbook_versions WHERE playbook_id=?",
                        (pb["id"],)).fetchone()
    assert tuple(row) == ("Lama", "L1", "block"), tuple(row)


def test_disabled_is_signed():
    real, pbs.enabled = pbs.enabled, lambda: False
    try:
        out = pbs.agent_payload("t3")
    finally:
        pbs.enabled = real
    raw = base64.b64decode(out["playbook_payload"])
    assert pbs.verify_bytes(raw, out["playbook_signature"]) and json.loads(raw)["enabled"] is False


HARNESS = r"""
param([string]$Agent, [string]$Dir)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Agent, [ref]$null, [ref]$null)
$want = @("Get-Epoch", "Test-PlaybookSignature", "Get-PlaybookKeyId", "Read-PlaybookDocument",
          "Set-PlaybookRules", "Save-PlaybookCache", "Load-PlaybookCache", "Update-Playbooks")
foreach ($f in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    if ($want -contains $f.Name) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$script:Log = @()
function Write-Log { param([string]$Level, [string]$Message) $script:Log += ($Level + " " + $Message) }
$script:StateRoot = Join-Path $Dir "state"
New-Item -ItemType Directory -Path $script:StateRoot -Force | Out-Null
$script:PlaybookPath = Join-Path $script:StateRoot "playbooks.json"
$script:PlaybookPinPath = Join-Path $script:StateRoot "playbook_pin.json"
function Reset-Agent {
    $script:Playbooks = @(); $script:PlaybookVersion = ""; $script:PlaybooksEnabled = $true
    $script:PlaybookStamp = [double]0; $script:PlaybookSaved = ""
}
Reset-Agent
$out = @()
foreach ($step in @(Get-Content (Join-Path $Dir "steps.json") -Raw | ConvertFrom-Json)) {
    $script:Log = @()
    if (Test-Path $script:PlaybookPath) { (Get-Item $script:PlaybookPath).LastWriteTimeUtc = [datetime]"2001-01-01" }
    $script:Cfg = @{ playbook_key_sha256 = [string]$step.config_key }
    if ($step.op -eq "restart") { Reset-Agent; Load-PlaybookCache }
    elseif ($step.op -eq "reinstall") {
        Remove-Item $script:PlaybookPath, $script:PlaybookPinPath -ErrorAction SilentlyContinue; Reset-Agent }
    elseif ($step.op -eq "lose_cache") { Remove-Item $script:PlaybookPath }
    elseif ($step.op -eq "break_pin") { Set-Content $script:PlaybookPinPath "{}" }
    else { Update-Playbooks -Conf $step.conf }
    $out += [pscustomobject]@{ name = $step.name; rules = @($script:Playbooks).Count
        enabled = $script:PlaybooksEnabled; log = ($script:Log -join "|")
        wrote = ((Test-Path $script:PlaybookPath) -and (Get-Item $script:PlaybookPath).LastWriteTimeUtc.Year -gt 2001) }
}
ConvertTo-Json @($out) -Depth 5 | Set-Content (Join-Path $Dir "out.json")
"""


def test_agent_takes_only_pinned_rules():
    pwsh = os.environ.get("PWSH") or shutil.which("pwsh")
    if not pwsh:
        print("SKIP  agent part: no pwsh")
        return
    pb = _make("Agen", "rahasia", "t4")
    pbs.activate(pb["id"], 1, "t", tenant="t4")
    _make("Lain", "x", "t5")

    def conf(tenant="t4", shift=0.0, on=True):
        real = time.time
        pbs.time.time = lambda: real() + shift
        try:
            return {"feature_playbooks": on, **pbs.build_payload(tenant, on)}
        finally:
            pbs.time.time = real

    own_key = pbs.key_fingerprint()
    good = conf()
    real_key, pbs._private_key = pbs._private_key, rsa.generate_private_key(65537, 2048)
    forged = conf()
    pbs._private_key = real_key
    tampered = dict(good, playbook_payload=base64.b64encode(
        base64.b64decode(good["playbook_payload"]).replace(b"block", b"warn ")).decode())
    unsigned_off = {"feature_playbooks": False, "playbook_payload": "", "playbook_signature": "",
                    "playbook_pubkey": {}}
    # name, step, expected rule count, expected enabled
    plan = [
        ("stale on first contact", {"conf": conf(shift=-90000)}, 0, True),
        ("first contact pins", {"conf": good}, 1, True),
        ("same again", {"conf": good}, 1, True),
        ("cache file is gone", {"op": "lose_cache"}, 1, True),
        ("same after loss", {"conf": good}, 1, True),
        ("other key", {"conf": forged}, 1, True),
        ("tampered", {"conf": tampered}, 1, True),
        ("other tenant", {"conf": conf("t5")}, 1, True),
        ("unsigned off", {"conf": unsigned_off}, 1, True),
        ("replay of older payload", {"conf": conf("t4", -3600, False)}, 1, True),
        ("far future", {"conf": conf("t4", 90000, False)}, 1, True),
        ("restart uses cache", {"op": "restart"}, 1, True),
        ("same after restart", {"conf": good}, 1, True),
        ("other key after restart", {"conf": forged}, 1, True),
        ("signed off", {"conf": conf(on=False)}, 0, False),
        ("signed on", {"conf": conf()}, 1, True),
        ("damaged pin fails closed", {"op": "break_pin"}, 1, True),
        ("no new trust with damaged pin", {"conf": forged}, 1, True),
        ("reinstall", {"op": "reinstall"}, 0, True),
        ("configured key beats first contact", {"conf": forged, "config_key": own_key}, 0, True),
        ("configured key accepts panel", {"conf": conf(), "config_key": own_key.upper()}, 1, True),
    ]
    work = Path(tmpdir(prefix="garuda-agent-"))
    (work / "run.ps1").write_text(HARNESS)
    (work / "steps.json").write_text(json.dumps(
        [{"op": "", "conf": None, "config_key": "", "name": n, **s} for n, s, _, _ in plan]))
    subprocess.run([pwsh, "-NoProfile", "-File", str(work / "run.ps1"), "-Agent", str(AGENT),
                    "-Dir", str(work)], check=True, timeout=90,
                   env={**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"})
    got = json.loads((work / "out.json").read_text())
    for (name, _, rules, on), g in zip(plan, got, strict=True):
        assert (g["rules"], g["enabled"]) == (rules, on), (name, g)
    by = {g["name"]: g["log"] for g in got}
    assert [g["name"] for g in got if g["wrote"]] == [
        "first contact pins", "same after loss", "signed off", "signed on",
        "configured key accepts panel"], [g["name"] for g in got if g["wrote"]]
    assert not by["same again"], by
    assert own_key in by["first contact pins"], by  # same fingerprint as the panel shows
    assert "unknown key" in by["other key"] and "tenant" in by["other tenant"], by
    assert "older" in by["replay of older payload"], by


def main() -> int:
    _boot()
    failed = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS", name)
        except AssertionError as exc:
            failed += 1
            print("FAIL", name, "->", exc)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("ERROR", name, "->", type(exc).__name__, exc)
    print("\n%d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
