"""Orchestration: parse both CBOMs, evaluate a policy, score and diff findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import __version__
from .engine import DiffResult, diff_boms
from .parser import ParsedBOM, parse_bom
from .policies import SEVERITY_RANK, Finding, Policy, get_policy, severity_at_least
from .scoring import (
    MoscaParams,
    ScoreResult,
    aggregate_remediations,
    compute_score,
    hndl_level,
    remediation_for,
)

__all__ = ["AnalysisReport", "SCHEMA_VERSION", "analyze"]

SCHEMA_VERSION = "2.0"


@dataclass
class AnalysisReport:
    baseline_path: str
    current_path: str
    legacy: DiffResult
    policy: Policy
    baseline_bom: ParsedBOM
    current_bom: ParsedBOM
    baseline_score: ScoreResult
    current_score: ScoreResult
    new_findings: List[Finding]
    resolved_findings: List[Finding]
    persisting_findings: List[Finding]
    mosca: MoscaParams
    reference_time: datetime
    warnings: List[str] = field(default_factory=list)

    @property
    def score_delta(self) -> int:
        return self.current_score.score - self.baseline_score.score

    @property
    def all_findings(self) -> List[Finding]:
        return [*self.new_findings, *self.persisting_findings, *self.resolved_findings]

    @property
    def open_findings(self) -> List[Finding]:
        return [*self.new_findings, *self.persisting_findings]

    def new_findings_at_least(self, severity: str) -> List[Finding]:
        return [f for f in self.new_findings if severity_at_least(f.severity, severity)]

    def remediations(self) -> List[Dict[str, Any]]:
        return aggregate_remediations(self.open_findings)

    def badge(self) -> Dict[str, Any]:
        """shields.io endpoint badge (https://shields.io/badges/endpoint-badge)."""
        score = self.current_score.score
        color = "brightgreen" if score >= 80 else "yellow" if score >= 50 else "red"
        return {
            "schemaVersion": 1,
            "label": "quantum readiness",
            "message": f"{score}/100 ({self.score_delta:+d})",
            "color": color,
        }

    def findings_summary(self) -> Dict[str, Any]:
        def by_severity(findings: List[Finding]) -> Dict[str, int]:
            counts: Dict[str, int] = {}
            for f in findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            return dict(sorted(counts.items(), key=lambda kv: -SEVERITY_RANK[kv[0]]))

        return {
            "new": len(self.new_findings),
            "resolved": len(self.resolved_findings),
            "persisting": len(self.persisting_findings),
            "new_by_severity": by_severity(self.new_findings),
            "open_by_severity": by_severity(self.open_findings),
        }

    def hndl_summary(self) -> Dict[str, Any]:
        base_high = {
            a.fingerprint for a in self.baseline_bom.assets
            if hndl_level(a, self.mosca, self.reference_time) == "high"
        }
        new_high = sorted(
            a.name for a in self.current_bom.assets
            if hndl_level(a, self.mosca, self.reference_time) == "high"
            and a.fingerprint not in base_high
        )
        return {
            "baseline": dict(self.baseline_score.hndl),
            "current": dict(self.current_score.hndl),
            "new_high_risk_assets": new_high,
            "mosca": self.mosca.to_dict(),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": {"name": "cbom-diff", "version": __version__},
            "reference_time": self.reference_time.isoformat(),
            "policy_profile": self.policy.to_dict(),
            "baseline_score": self.baseline_score.score,
            "current_score": self.current_score.score,
            "score_delta": self.score_delta,
            "scores": {
                "baseline": self.baseline_score.to_dict(),
                "current": self.current_score.to_dict(),
            },
            "badge": self.badge(),
            "findings_summary": self.findings_summary(),
            "findings": [f.to_dict() for f in self.all_findings],
            "remediations": self.remediations(),
            "hndl": self.hndl_summary(),
            "assets": [a.to_dict() for a in self.current_bom.assets],
            "warnings": list(self.warnings),
        }


def _diff_findings(baseline: List[Finding], current: List[Finding]):
    base_keys = {f.key: f for f in baseline}
    cur_keys = {f.key: f for f in current}
    new = [f for f in current if f.key not in base_keys]
    persisting = [f for f in current if f.key in base_keys]
    resolved = [f for f in baseline if f.key not in cur_keys]
    for f in new:
        f.status = "new"
    for f in persisting:
        f.status = "persisting"
    for f in resolved:
        f.status = "resolved"
    return new, resolved, persisting


def analyze(
    baseline_doc: Dict[str, Any],
    current_doc: Dict[str, Any],
    policy: Optional[Policy] = None,
    *,
    reference_time: Optional[datetime] = None,
    mosca: Optional[MoscaParams] = None,
    baseline_path: str = "baseline",
    current_path: str = "current",
) -> AnalysisReport:
    """Run the full analysis of two loaded CycloneDX documents."""
    policy = policy or get_policy("default")
    now = reference_time or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    mosca = mosca or MoscaParams()

    base_bom = parse_bom(baseline_doc)
    cur_bom = parse_bom(current_doc)

    hygiene = policy if policy.name == "default" and policy.source == "builtin" else get_policy("default")
    base_score = compute_score(base_bom, hygiene.evaluate(base_bom, now), mosca, now)
    cur_score = compute_score(cur_bom, hygiene.evaluate(cur_bom, now), mosca, now)

    base_findings = policy.evaluate(base_bom, now)
    cur_findings = policy.evaluate(cur_bom, now)
    for finding in (*base_findings, *cur_findings):
        finding.remediation = remediation_for(finding, policy.remediation_profile)
        finding.hndl = hndl_level(finding.asset, mosca, now)
    new, resolved, persisting = _diff_findings(base_findings, cur_findings)

    warnings = [f"baseline: {w}" for w in base_bom.warnings]
    warnings += [f"current: {w}" for w in cur_bom.warnings]

    return AnalysisReport(
        baseline_path=baseline_path,
        current_path=current_path,
        legacy=diff_boms(baseline_doc, current_doc),
        policy=policy,
        baseline_bom=base_bom,
        current_bom=cur_bom,
        baseline_score=base_score,
        current_score=cur_score,
        new_findings=new,
        resolved_findings=resolved,
        persisting_findings=persisting,
        mosca=mosca,
        reference_time=now,
        warnings=warnings,
    )
