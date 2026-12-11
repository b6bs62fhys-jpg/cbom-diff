"""Output formats: text, json, sarif (2.1.0) and markdown (PR comment)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__
from .analysis import AnalysisReport
from .engine import CryptoAsset, DiffResult
from .policies import RULES, SEVERITY_RANK, Finding

__all__ = [
    "FORMATS",
    "SARIF_SCHEMA",
    "render",
    "render_json",
    "render_legacy_text",
    "render_markdown",
    "render_sarif",
    "render_text",
]

FORMATS = ("text", "json", "sarif", "markdown")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/b6bs62fhys-jpg/cbom-diff"
MARKDOWN_MARKER = "<!-- cbom-diff:report -->"

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


# --------------------------------------------------------------------------- #
# text
# --------------------------------------------------------------------------- #

_LEGACY_SECTIONS = (
    ("added_broken", "Added broken legacy algorithms"),
    ("added_vulnerable", "Added quantum-vulnerable algorithms"),
    ("added_safe", "Added PQC / strong symmetric algorithms"),
    ("added_unclassified", "Added unclassified assets"),
    ("removed_broken", "Removed broken legacy algorithms"),
    ("removed_vulnerable", "Removed quantum-vulnerable algorithms"),
    ("removed_safe", "Removed PQC / strong symmetric algorithms"),
    ("removed_unclassified", "Removed unclassified assets"),
)


def _format_asset(asset: CryptoAsset) -> str:
    where = f" @ {asset.location}" if asset.location else ""
    return f"    - {asset.name} [{asset.primitive}]{where}"


def render_legacy_text(result: DiffResult, baseline: str, current: str) -> List[str]:
    """The algorithm diff block of cbom-diff 0.1 (kept stable for scripts)."""
    lines = [
        f"cbom-diff: {baseline} -> {current}",
        f"  baseline assets: {result.baseline_count}, current assets: "
        f"{result.current_count}, unchanged: {result.unchanged_count}",
        "",
    ]
    for attr, title in _LEGACY_SECTIONS:
        assets = getattr(result, attr)
        if not assets and attr.endswith("_unclassified"):
            continue
        lines.append(f"  {title}: {len(assets)}")
        lines.extend(_format_asset(a) for a in assets)
    return lines


def _gate_lines(violations: Sequence[str]) -> List[str]:
    if violations:
        return ["POLICY VIOLATION", *[f"  - {v}" for v in violations]]
    return ["No policy violation."]


def _finding_line(f: Finding) -> List[str]:
    where = f" @ {f.asset.location}" if f.asset.location else ""
    return [
        f"    [{f.severity.upper():8}] {f.rule_id}: {f.message}{where}",
        f"               HNDL: {f.hndl} | fix: {f.remediation}",
    ]


def render_text(report: AnalysisReport, violations: Sequence[str]) -> str:
    lines = render_legacy_text(report.legacy, report.baseline_path, report.current_path)
    delta = report.score_delta
    mosca = report.mosca
    lines += [
        "",
        f"  Quantum-Readiness-Score: {report.baseline_score.score} -> "
        f"{report.current_score.score} (delta {delta:+d})",
        f"  Policy profile: {report.policy.name}"
        + (f" ({report.policy.source})" if report.policy.source != "builtin" else ""),
        f"  HNDL risk (current): high {report.current_score.hndl['high']}, "
        f"medium {report.current_score.hndl['medium']}, low {report.current_score.hndl['low']}"
        f" | Mosca X+Y={mosca.shelf_life_years + mosca.migration_years:g} vs Z={mosca.crqc_years:g}"
        f" -> {'AT RISK' if mosca.at_risk else 'ok'}",
        "",
        f"  New findings: {len(report.new_findings)}",
    ]
    for finding in report.new_findings:
        lines += _finding_line(finding)
    lines.append(f"  Resolved findings: {len(report.resolved_findings)}")
    for finding in report.resolved_findings:
        lines.append(f"    [{finding.severity.upper():8}] {finding.rule_id}: {finding.message}")
    lines.append(f"  Persisting findings: {len(report.persisting_findings)}")

    remediations = report.remediations()
    if remediations:
        lines += ["", "  Remediation plan:"]
        for item in remediations:
            lines.append(
                f"    - [{item['severity']}] {item['recommendation']} "
                f"({', '.join(item['assets'])})"
            )
    lines.append("")
    lines += _gate_lines(violations)
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# json
# --------------------------------------------------------------------------- #


def render_json(report: AnalysisReport, violations: Sequence[str]) -> str:
    payload: Dict[str, Any] = {
        "baseline": report.baseline_path,
        "current": report.current_path,
        **report.legacy.to_dict(),
        "policy": {"violated": bool(violations), "violations": list(violations)},
    }
    payload.update(report.to_dict())
    return json.dumps(payload, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# sarif
# --------------------------------------------------------------------------- #


def _uri(location: str) -> str:
    uri = location.replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri


def _line_of(text_lines: Optional[List[str]], needle: Optional[str]) -> Optional[int]:
    if not text_lines or not needle:
        return None
    quoted = json.dumps(needle)
    for index, line in enumerate(text_lines, start=1):
        if quoted in line:
            return index
    return None


def _sarif_locations(finding: Finding, cbom_path: str, cbom_lines: Optional[List[str]]):
    locations = []
    for occ in finding.asset.occurrences[:10]:
        physical: Dict[str, Any] = {"artifactLocation": {"uri": _uri(occ.location)}}
        if occ.line and occ.line > 0:
            physical["region"] = {"startLine": occ.line}
        locations.append({"physicalLocation": physical})
    if not locations:
        physical = {"artifactLocation": {"uri": _uri(cbom_path)}}
        line = _line_of(cbom_lines, finding.asset.bom_ref) or _line_of(cbom_lines, finding.asset.raw_name)
        physical["region"] = {"startLine": line or 1}
        locations.append({"physicalLocation": physical})
    return locations


def _sarif_rule(rule_id: str) -> Dict[str, Any]:
    rule = RULES[rule_id]
    return {
        "id": rule.id,
        "name": "".join(part.capitalize() for part in rule.id.lower().split("-")),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": rule.description, "markdown": f"**{rule.title}**\n\n{rule.description}"},
        "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
        "properties": {
            "tags": list(rule.tags),
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "precision": "high",
            "problem.severity": "error" if SARIF_LEVEL[rule.severity] == "error" else "warning",
        },
    }


def _fingerprint(finding: Finding) -> str:
    raw = "|".join([finding.rule_id, *finding.asset.fingerprint])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def render_sarif(
    report: AnalysisReport, violations: Sequence[str], include_persisting: bool = False
) -> str:
    findings = list(report.new_findings)
    if include_persisting:
        findings += report.persisting_findings
    rule_ids = sorted({f.rule_id for f in findings})
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}

    cbom_lines: Optional[List[str]] = None
    try:
        cbom_lines = Path(report.current_path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        cbom_lines = None

    results = []
    for finding in findings:
        results.append({
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": SARIF_LEVEL[finding.severity],
            "kind": "fail",
            "baselineState": "new" if finding.status == "new" else "unchanged",
            "message": {"text": f"{finding.message}. Remediation: {finding.remediation}"},
            "locations": _sarif_locations(finding, report.current_path, cbom_lines),
            "partialFingerprints": {"cbomDiffFinding/v1": _fingerprint(finding)},
            "properties": {
                "severity": finding.severity,
                "security-severity": SECURITY_SEVERITY[finding.severity],
                "asset": finding.asset.name,
                "assetType": finding.asset.asset_type,
                "category": finding.asset.category,
                "usage": finding.asset.usage,
                "hndl": finding.hndl,
                "remediation": finding.remediation,
            },
        })

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "cbom-diff",
                "semanticVersion": __version__,
                "version": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_sarif_rule(r) for r in rule_ids],
            }},
            "automationDetails": {"id": f"cbom-diff/{report.policy.name}/"},
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "warning", "message": {"text": w}} for w in report.warnings
                ],
            }],
            "results": results,
            "properties": {
                "policy": report.policy.name,
                "baselineScore": report.baseline_score.score,
                "currentScore": report.current_score.score,
                "scoreDelta": report.score_delta,
                "gateViolations": list(violations),
            },
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# markdown
# --------------------------------------------------------------------------- #


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


_SEVERITY_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def _delta_text(delta: int) -> str:
    if delta > 0:
        return f"▲ +{delta} 🟢"
    if delta < 0:
        return f"▼ {delta} 🔴"
    return "± 0 ⚪"


def _finding_table(findings: List[Finding], with_fix: bool = True) -> List[str]:
    header = "| Severity | Rule | Asset | Location | HNDL |" + (" Remediation |" if with_fix else "")
    sep = "|---|---|---|---|---|" + ("---|" if with_fix else "")
    rows = [header, sep]
    for f in findings:
        row = (
            f"| {_SEVERITY_ICON[f.severity]} {f.severity} | `{f.rule_id}` | {_md(f.asset.name)} "
            f"| {_md(f.asset.location or '–')} | {f.hndl} |"
        )
        if with_fix:
            row += f" {_md(f.remediation)} |"
        rows.append(row)
    return rows


def _details(summary: str, body: List[str], open_: bool = False) -> List[str]:
    return [f"<details{' open' if open_ else ''}>", f"<summary>{summary}</summary>", "", *body, "", "</details>", ""]


def render_markdown(report: AnalysisReport, violations: Sequence[str]) -> str:
    legacy = report.legacy
    base, cur = report.baseline_score, report.current_score
    gate = "❌ failed" if violations else "✅ passed"
    lines = [
        MARKDOWN_MARKER,
        "## 🔐 CBOM Diff: Quantum Readiness",
        "",
        f"**Quantum readiness: {cur.score}/100 ({_delta_text(report.score_delta)})** · "
        f"Policy: `{report.policy.name}` · Gate: **{gate}**",
        "",
        f"> Badge: `quantum-readiness | {cur.score}/100 ({report.score_delta:+d})`",
        "",
        "| Metric | Baseline | Current | Δ |",
        "|---|---:|---:|---:|",
        f"| Quantum-Readiness-Score | {base.score} | {cur.score} | {report.score_delta:+d} |",
        f"| Crypto assets | {base.asset_count} | {cur.asset_count} | {cur.asset_count - base.asset_count:+d} |",
    ]
    for key, label in (("broken_legacy", "Broken legacy"), ("quantum_vulnerable", "Quantum-vulnerable"),
                       ("pqc_or_symmetric_safe", "PQC / strong symmetric")):
        b, c = base.by_category.get(key, 0), cur.by_category.get(key, 0)
        lines.append(f"| {label} | {b} | {c} | {c - b:+d} |")
    lines += [
        f"| HNDL high risk | {base.hndl['high']} | {cur.hndl['high']} | {cur.hndl['high'] - base.hndl['high']:+d} |",
        "",
        "| Change | Count |",
        "|---|---:|",
        f"| ➕ broken algorithms added | {len(legacy.added_broken)} |",
        f"| ➕ quantum-vulnerable algorithms added | {len(legacy.added_vulnerable)} |",
        f"| ➕ PQC / strong symmetric added | {len(legacy.added_safe)} |",
        f"| ➖ broken algorithms removed | {len(legacy.removed_broken)} |",
        f"| ➖ quantum-vulnerable algorithms removed | {len(legacy.removed_vulnerable)} |",
        f"| 🆕 new policy findings | {len(report.new_findings)} |",
        f"| ✅ resolved policy findings | {len(report.resolved_findings)} |",
        "",
    ]
    if violations:
        lines += ["**Gate violations:**", "", *[f"- {_md(v)}" for v in violations], ""]

    if report.new_findings:
        lines += _details(f"🆕 New findings ({len(report.new_findings)})",
                          _finding_table(report.new_findings), open_=True)
    if report.resolved_findings:
        lines += _details(f"✅ Resolved findings ({len(report.resolved_findings)})",
                          _finding_table(report.resolved_findings, with_fix=False))
    if report.persisting_findings:
        lines += _details(f"📌 Persisting findings ({len(report.persisting_findings)})",
                          _finding_table(report.persisting_findings))
    remediations = report.remediations()
    if remediations:
        body = [f"- {_SEVERITY_ICON[r['severity']]} **{_md(r['recommendation'])}**: "
                f"{_md(', '.join(r['assets']))}" for r in remediations]
        lines += _details(f"🛠 Remediation plan ({len(remediations)})", body)
    mosca = report.mosca
    lines += _details("⏳ HNDL / Mosca", [
        f"- Data shelf life **X = {mosca.shelf_life_years:g}** years, migration time "
        f"**Y = {mosca.migration_years:g}** years, CRQC horizon **Z = {mosca.crqc_years:g}** years",
        f"- X + Y {'>' if mosca.at_risk else '≤'} Z → "
        + ("**at risk: harvest-now-decrypt-later applies today**" if mosca.at_risk else "within margin"),
        f"- HNDL high-risk assets in current CBOM: {cur.hndl['high']}",
    ])
    if report.warnings:
        lines += _details(f"⚠️ Warnings ({len(report.warnings)})", [f"- {_md(w)}" for w in report.warnings])
    lines.append(f"<sub>Generated by cbom-diff {__version__} · policy `{report.policy.name}`</sub>")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #


_RENDERERS: Dict[str, Callable[..., str]] = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "markdown": render_markdown,
}


def render(fmt: str, report: AnalysisReport, violations: Sequence[str], **options: Any) -> str:
    if fmt not in _RENDERERS:
        raise ValueError(f"unknown format {fmt!r}")
    if fmt == "sarif":
        return render_sarif(report, violations, include_persisting=options.get("sarif_all", False))
    return _RENDERERS[fmt](report, violations)
