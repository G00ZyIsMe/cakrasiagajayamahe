"""Orchestrator — run all static analyzers over a bounded copy of the sample.

Never executes. Returns a single StaticResult dict. Each stage is isolated and
failure of one stage does not abort the rest. Output capped to limits.max_output.
"""
import json
import time
from . import entropy, strings, elf, pe, filetype, rules, network_ioc, golang, behavior, reverse, deep, rabin, capa_stage, floss_stage, unpack
from .limits import AnalysisLimits, DEFAULT
from . import ANALYZER_VERSION, __version__


def analyze_sample(data: bytes, limits: AnalysisLimits = DEFAULT) -> dict:
    if len(data) > limits.max_sample:
        return {"status": "error", "detail": f"sample exceeds {limits.max_sample} bytes"}
    t0 = time.time()
    res = {
        "analyzer": ANALYZER_VERSION, "profile": __version__,
        "file": filetype.sniff(data), "hashes": filetype.hashes(data),
        "stages": {},
    }
    ft = res["file"]["type"]
    # run stages; each isolated
    for name, fn in (("entropy", entropy.analyze), ("strings", strings.analyze),
                     ("rules", rules.analyze), ("network", network_ioc.analyze),
                     ("golang", golang.analyze), ("behavior", behavior.analyze),
                     ("reverse", reverse.analyze), ("deep", deep.analyze),
                     ("rabin", rabin.analyze), ("capa", capa_stage.analyze),
                     ("floss", floss_stage.analyze), ("unpack", unpack.analyze)):
        try:
            res["stages"][name] = fn(data, limits)
        except Exception as e:
            res["stages"][name] = {"status": "error", "detail": f"{type(e).__name__}: {e}"}
    if ft == "ELF":
        res["stages"]["elf"] = elf.analyze(data, limits)
    elif ft == "PE":
        res["stages"]["pe"] = pe.analyze(data, limits)

    # aggregate indicators (descriptive, not verdict)
    ind = []
    ent = res["stages"].get("entropy", {})
    if ent.get("peak_window", 0) >= 7.5:
        ind.append({"type": "entropy", "severity": "medium", "detail": f"peak entropy {ent['peak_window']} — likely packed/encrypted"})
    st = res["stages"].get("strings", {}).get("iocs", {})
    for u in st.get("urls", [])[:10]:
        ind.append({"type": "url", "severity": "low", "detail": u})
    for ip in st.get("ipv4", [])[:10]:
        ind.append({"type": "ipv4", "severity": "low", "detail": ip})
    for c in st.get("shell_cmds", [])[:10]:
        ind.append({"type": "shell_cmd", "severity": "high", "detail": c[:120]})
    for r in res["stages"].get("rules", {}).get("hits", []):
        ind.append({"type": "rule", "severity": r["severity"], "detail": f"{r['rule']}: {', '.join(r['matched'][:3])}"})
    for s in (res["stages"].get("elf") or res["stages"].get("pe") or {}).get("suspicious_traits", []):
        ind.append({"type": "trait", "severity": "medium", "detail": s})
    for ni in res["stages"].get("network", {}).get("indicators", []):
        ind.append(ni)
    beh = res["stages"].get("behavior", {})
    # String-derived capability + its own risk score would double-count one weak
    # signal; both stay "medium" so stock coreutils is not flagged as suspicious.
    for cap in beh.get("high_severity_caps", [])[:8]:
        ind.append({"type": "behavior", "severity": "medium", "detail": f"capability: {cap}"})
    if beh.get("behavioral_risk") in ("high", "critical"):
        ind.append({"type": "risk", "severity": "medium", "detail": f"behavioral_risk={beh['behavioral_risk']}"})
    for tid in beh.get("mitre_techniques", [])[:16]:
        ind.append({"type": "mitre", "severity": "medium", "detail": f"MITRE ATT&CK {tid}"})
    for t in res["stages"].get("reverse", {}).get("suspicious_traits", []):
        ind.append({"type": "reverse", "severity": "medium", "detail": t})
    rb = res["stages"].get("rabin", {})
    for section in rb.get("rwx_sections", []):
        ind.append({"type": "rabin", "severity": "medium", "detail": f"RWX section: {section}"})
    suspicious = {x.lower() for x in rb.get("suspicious_apis", [])}
    if any("virtualalloc" in x.lower() for x in suspicious) and any("writeprocessmemory" in x.lower() for x in suspicious) and any("createremotethread" in x.lower() for x in suspicious):
        ind.append({"type": "rabin", "severity": "high", "detail": "injection API combination"})
    for capability in res["stages"].get("capa", {}).get("capabilities", []):
        namespace = str(capability.get("namespace", ""))
        severity = "high" if any(namespace.startswith(prefix) for prefix in ("anti-analysis/", "host-interaction/process/inject", "communication/c2", "persistence/", "impact/")) else "medium"
        ind.append({"type": "capa", "severity": severity, "detail": capability.get("name", "")})
        for attack in capability.get("attack", []):
            attack_id = attack.get("id") if isinstance(attack, dict) else None
            if attack_id and attack_id not in beh.get("mitre_techniques", []):
                beh.setdefault("mitre_techniques", []).append(attack_id)
    go = res["stages"].get("golang", {})
    if go.get("status") == "ok":
        for b in go.get("behavior_hints", []):
            ind.append({"type": "golang", "severity": "low", "detail": f"go: {b}"})

    # Consume the recovered payload of a packed sample: its strings/behavior/
    # network were invisible on the outer stub, so fold them into indicators and
    # merge its risk score into the behavior used for final scoring.
    unp = res["stages"].get("unpack", {})
    payload = unp.get("payload") or {}
    if unp.get("packer") and payload:
        ind.append({"type": "packed", "severity": "high", "detail": f"{unp['packer']}-packed — recovered payload re-analyzed"})
        pbeh = payload.get("behavior", {})
        for cap in pbeh.get("high_severity_caps", [])[:8]:
            ind.append({"type": "behavior", "severity": "high", "detail": f"packed-payload capability: {cap}"})
        for tid in pbeh.get("mitre_techniques", [])[:16]:
            ind.append({"type": "mitre", "severity": "high", "detail": f"packed-payload MITRE {tid}"})
        for ni in payload.get("network", {}).get("indicators", []):
            ind.append(ni)
        for c in payload.get("strings", {}).get("iocs", {}).get("shell_cmds", [])[:8]:
            ind.append({"type": "shell_cmd", "severity": "high", "detail": f"packed: {c[:110]}"})
        if pbeh.get("risk_score", 0) > beh.get("risk_score", 0):
            beh = {**beh, **{k: pbeh[k] for k in ("risk_score", "risk_tier", "behavioral_risk", "capability_count", "high_severity_caps") if k in pbeh}}

    res["indicators"] = ind[:512]
    res["verdict"] = "no-indicators" if not ind else f"{len(ind)}-indicators"

    # static_verdict: NOT named final_verdict — sandbox_service overwrites that key with the VT-merged verdict.
    score = beh.get("risk_score", 0)
    tier = beh.get("risk_tier", "low")
    # bump deterministically when hard evidence exists beyond behavior inference
    net = res["stages"].get("network", {})
    rev = res["stages"].get("reverse", {})
    hard_hits = 0
    reasons = []
    if beh.get("capability_count", 0):
        reasons.append(f"{beh['capability_count']} behavioral capabilities inferred "
                       f"({', '.join(beh.get('high_severity_caps', [])[:4]) or 'none high-severity'})")
    if beh.get("mitre_techniques"):
        reasons.append(f"MITRE ATT&CK: {', '.join(beh['mitre_techniques'][:8])}")
    if net.get("beacon_paths"):
        hard_hits += 1
        reasons.append(f"beacon/gate URIs present ({', '.join(net['beacon_paths'][:3])})")
    if net.get("known_c2_ports"):
        hard_hits += 1
        reasons.append(f"known C2/backdoor ports ({', '.join(map(str, net['known_c2_ports'][:5]))})")
    if rev.get("notable_syscalls"):
        hard_hits += 1
        reasons.append(f"resolved syscalls: {', '.join(rev['notable_syscalls'][:5])}")
    if rev.get("embedded_payloads"):
        hard_hits += 1
        reasons.append(f"{len(rev['embedded_payloads'])} embedded payload(s) carved "
                       f"({rev['embedded_payloads'][0].get('type','?')})")
    if go.get("status") == "ok" and go.get("suspicious_funcs"):
        hard_hits += 1
        reasons.append(f"suspicious Go pclntab functions ({', '.join(go['suspicious_funcs'][:3])})")
    # effective verdict score: behavior score scaled up by corroborating hard evidence
    eff = min(100, score + 10 * hard_hits)

    # Security-critical: string-derived capabilities are hints, not evidence. Coreutils
    # help text contains "setuid"/"sudo" and previously made /bin/ls score 54.
    _sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for _i in ind:
        _s = (_i.get("severity") or "").lower()
        if _s in _sev:
            _sev[_s] += 1
    strong = _sev["critical"] + _sev["high"]
    families = {}
    for indicator in ind:
        severity = indicator.get("severity", "").lower()
        weight = {"critical": 40, "high": 20}.get(severity, 0)
        if weight:
            family = indicator["type"]
            families[family] = max(families.get(family, 0), weight)
    corroborated = _sev["critical"] >= 1 or len(families) >= 2
    eff = min(100, sum(families.values())) if corroborated else 0

    # High-confidence behavioral risk is real evidence even when every indicator
    # was emitted at "medium" (e.g. stripped Go binaries: no imports, capa times
    # out, only string-derived caps survive). If the behavioral engine reached
    # high/critical AND hard structural evidence corroborates it, that risk must
    # not be zeroed out by corroboration gating built for single-string noise.
    beh_score = beh.get("risk_score", 0)
    structural_hits = (
        bool(net.get("beacon_paths")) or bool(net.get("known_c2_ports"))
        or bool(rev.get("notable_syscalls")) or bool(rev.get("embedded_payloads"))
        or bool(go.get("suspicious_funcs"))
    )
    if eff == 0 and beh_score >= 40 and structural_hits:
        # behavioral risk + at least one independent structural hard-hit
        eff = min(100, max(beh_score, 40) + 10)
        reasons.append(f"behavioral risk {beh_score} corroborated by structural evidence")
    score = eff
    tier = "critical" if eff >= 80 else "high" if eff >= 40 else "low"
    hard_hits = len(families) + (1 if structural_hits else 0)
    reasons = [f"Independent high/critical evidence families: {len(families)}",
               f"Behavioral risk score: {beh_score} (tier {beh.get('risk_tier','?')})",
               f"Structural hard-hits corroborating: {structural_hits}",
               "Corroboration satisfied." if corroborated or eff else "Insufficient corroboration; no positive static verdict."]
    if eff >= 80:
        fv = "malicious"
    elif eff >= 40:
        fv = "suspicious"
    else:
        fv = "no-indicators"
        eff = 0
    res["static_verdict"] = {
        "label": fv, "risk_score": score, "risk_tier": tier,
        "effective_score": eff, "hard_evidence_hits": hard_hits,
        "mitre_techniques": beh.get("mitre_techniques", []),
        "reasoning": reasons,
        "summary_id": beh.get("summary_id", ""),
    }

    res["verdict_note"] = ("Static triage only — no execution. Absence of indicators is "
                           "NOT proof of safety. Correlate with SIEM/fleet before action.")
    res["elapsed_ms"] = int((time.time() - t0) * 1000)
    # cap output
    out = json.dumps(res)
    while len(out.encode()) > limits.max_output and res["indicators"]:
        res["indicators"].pop()
        res["truncated"] = True
        out = json.dumps(res)
    return res
