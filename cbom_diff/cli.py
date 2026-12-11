"""Command-line interface for cbom-diff.

Exit codes:
    0  success, no gate violation
    1  gate violation (--fail-on-regression, --fail-on-broken, --fail-on-policy,
       --min-score, --fail-on-score-drop)
    2  file not found, invalid JSON / CBOM / policy file, or bad arguments
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Sequence, TextIO

from . import __version__
from .analysis import AnalysisReport, analyze
from .engine import CBOMError, DiffResult, load_cbom
from .parser import parse_datetime
from .policies import BUILTIN_POLICIES, SEVERITIES, PolicyError, get_policy, severity_at_least
from .reporters import FORMATS, render, render_legacy_text
from .scoring import MoscaParams

EXIT_OK = 0
EXIT_POLICY_VIOLATION = 1
EXIT_ERROR = 2

POLICY_CHOICES = (*BUILTIN_POLICIES, "custom")


class _UsageError(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbom-diff",
        description=(
            "Compare two CycloneDX 1.6/1.7 CBOM files: PQC readiness, compliance "
            "policies (BSI TR-02102, CNSA 2.0, custom), quantum-readiness score and "
            "HNDL risk."
        ),
        epilog="Exit codes: 0 = ok, 1 = gate violation, 2 = input or usage error.",
    )
    parser.add_argument("baseline", nargs="?", help="baseline CBOM (CycloneDX JSON)")
    parser.add_argument("current", nargs="?", help="current CBOM (CycloneDX JSON)")

    out = parser.add_argument_group("output")
    out.add_argument("--format", choices=FORMATS, default="text",
                     help="output format (default: text)")
    out.add_argument("-o", "--output", metavar="FILE",
                     help="write the report to FILE instead of stdout")
    out.add_argument("--json-output", metavar="FILE", help="additionally write a JSON report")
    out.add_argument("--sarif-output", metavar="FILE", help="additionally write a SARIF 2.1.0 report")
    out.add_argument("--markdown-output", metavar="FILE", help="additionally write a Markdown report")
    out.add_argument("--sarif-all", action="store_true",
                     help="include persisting findings in SARIF (default: only new ones)")

    pol = parser.add_argument_group("policy")
    pol.add_argument("--policy", choices=POLICY_CHOICES, default=None,
                     help="compliance profile (default: default; 'custom' needs --policy-file)")
    pol.add_argument("--policy-file", metavar="FILE",
                     help="custom JSON policy (implies --policy custom)")
    pol.add_argument("--list-policies", action="store_true",
                     help="list the built-in policy profiles and exit")
    pol.add_argument("--reference-date", metavar="DATE",
                     help="evaluate certificate/key validity at DATE (ISO 8601, default: now)")

    gate = parser.add_argument_group("gates (exit code 1)")
    gate.add_argument("--fail-on-regression", action="store_true",
                      help="fail if quantum-vulnerable or broken algorithms were added")
    gate.add_argument("--fail-on-broken", action="store_true",
                      help="fail if broken legacy algorithms were added")
    gate.add_argument("--fail-on-policy", action="store_true",
                      help="fail on new policy findings at or above --fail-severity")
    gate.add_argument("--fail-severity", choices=SEVERITIES[1:], default="low",
                      help="minimum severity for --fail-on-policy (default: low)")
    gate.add_argument("--min-score", type=int, metavar="N",
                      help="fail if the current quantum-readiness score is below N (0-100)")
    gate.add_argument("--fail-on-score-drop", action="store_true",
                      help="fail if the quantum-readiness score decreased")

    risk = parser.add_argument_group("HNDL / Mosca (years)")
    risk.add_argument("--data-shelf-life", type=float, default=10.0, metavar="X",
                      help="how long data must stay confidential (default: 10)")
    risk.add_argument("--migration-time", type=float, default=5.0, metavar="Y",
                      help="time needed to migrate to PQC (default: 5)")
    risk.add_argument("--crqc-years", type=float, default=12.0, metavar="Z",
                      help="years until a cryptographically relevant quantum computer (default: 12)")

    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def evaluate_policy(
    result: DiffResult, fail_on_regression: bool, fail_on_broken: bool
) -> List[str]:
    """Legacy gate: violations of --fail-on-regression / --fail-on-broken."""
    violations: List[str] = []
    n_broken = len(result.added_broken)
    n_vulnerable = len(result.added_vulnerable)
    if fail_on_regression and (n_broken or n_vulnerable):
        violations.append(
            f"regression: {n_vulnerable} quantum-vulnerable and {n_broken} broken "
            "algorithm(s) added"
        )
    if fail_on_broken and n_broken:
        violations.append(f"broken: {n_broken} broken legacy algorithm(s) added")
    return violations


def evaluate_gates(report: AnalysisReport, args: argparse.Namespace) -> List[str]:
    violations = evaluate_policy(report.legacy, args.fail_on_regression, args.fail_on_broken)
    if args.fail_on_policy:
        hits = report.new_findings_at_least(args.fail_severity)
        if hits:
            violations.append(
                f"policy: {len(hits)} new finding(s) at or above '{args.fail_severity}' "
                f"(profile {report.policy.name})"
            )
    if args.min_score is not None and report.current_score.score < args.min_score:
        violations.append(
            f"score: current quantum-readiness score {report.current_score.score} "
            f"is below the minimum {args.min_score}"
        )
    if args.fail_on_score_drop and report.score_delta < 0:
        violations.append(f"score: quantum-readiness score dropped by {-report.score_delta}")
    return violations


def render_text(result: DiffResult, baseline: str, current: str, violations: Sequence[str]) -> str:
    """Legacy (0.1) text rendering of a plain :class:`DiffResult`."""
    lines = render_legacy_text(result, baseline, current) + [""]
    lines += ["POLICY VIOLATION", *[f"  - {v}" for v in violations]] if violations else ["No policy violation."]
    return "\n".join(lines)


def _list_policies(out: TextIO) -> None:
    for name, spec in BUILTIN_POLICIES.items():
        print(f"{name:15} {spec['description']}", file=out)
    print(f"{'custom':15} JSON policy file via --policy-file (see examples/policies/)", file=out)


def _validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.baseline is None or args.current is None:
        parser.error("the following arguments are required: baseline, current")
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        parser.error("--min-score must be between 0 and 100")
    for name in ("data_shelf_life", "migration_time", "crqc_years"):
        if getattr(args, name) < 0:
            parser.error(f"--{name.replace('_', '-')} must not be negative")


def _write(path: str, content: str) -> None:
    try:
        Path(path).write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
    except OSError as exc:
        raise CBOMError(f"cannot write {path}: {exc.strerror or exc}") from exc


def main(
    argv: Optional[Sequence[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.list_policies:
            _list_policies(out)
            return EXIT_OK
        _validate_args(parser, args)
    except SystemExit as exc:  # argparse: --help/--version -> 0, usage error -> 2
        code = exc.code
        return code if isinstance(code, int) else (EXIT_OK if code is None else EXIT_ERROR)

    try:
        reference_time = (
            parse_datetime(args.reference_date) if args.reference_date
            else datetime.now(timezone.utc)
        )
    except ValueError:
        print(f"cbom-diff: error: invalid --reference-date {args.reference_date!r}", file=err)
        return EXIT_ERROR

    try:
        policy_name = args.policy or ("custom" if args.policy_file else "default")
        policy = get_policy(policy_name, args.policy_file)
    except PolicyError as exc:
        print(f"cbom-diff: error: {exc}", file=err)
        return EXIT_ERROR

    try:
        baseline_bom = load_cbom(args.baseline)
        current_bom = load_cbom(args.current)
    except CBOMError as exc:
        print(f"cbom-diff: error: {exc}", file=err)
        return EXIT_ERROR

    mosca = MoscaParams(args.data_shelf_life, args.migration_time, args.crqc_years)
    report = analyze(
        baseline_bom,
        current_bom,
        policy,
        reference_time=reference_time,
        mosca=mosca,
        baseline_path=args.baseline,
        current_path=args.current,
    )
    for warning in report.warnings:
        print(f"cbom-diff: warning: {warning}", file=err)

    violations = evaluate_gates(report, args)
    try:
        primary = render(args.format, report, violations, sarif_all=args.sarif_all)
        if args.output:
            _write(args.output, primary)
        else:
            print(primary, file=out)
        for fmt, path in (("json", args.json_output), ("sarif", args.sarif_output),
                          ("markdown", args.markdown_output)):
            if path:
                _write(path, render(fmt, report, violations, sarif_all=args.sarif_all))
    except CBOMError as exc:
        print(f"cbom-diff: error: {exc}", file=err)
        return EXIT_ERROR

    return EXIT_POLICY_VIOLATION if violations else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
