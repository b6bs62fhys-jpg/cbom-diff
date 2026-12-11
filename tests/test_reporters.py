import json
import re

import pytest

from conftest import FIXTURES, REF_TIME, alg, bom
from cbom_diff.analysis import SCHEMA_VERSION, analyze
from cbom_diff.policies import RULES, get_policy
from cbom_diff.reporters import (
    FORMATS,
    MARKDOWN_MARKER,
    SARIF_SCHEMA,
    render,
    render_json,
    render_markdown,
    render_sarif,
    render_text,
)

ENT_BASE = FIXTURES / "enterprise_baseline.json"
ENT_CUR = FIXTURES / "enterprise_current.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def report():
    return analyze(load(ENT_BASE), load(ENT_CUR), get_policy("bsi-tr-02102"),
                   reference_time=REF_TIME, baseline_path=str(ENT_BASE), current_path=str(ENT_CUR))


@pytest.fixture
def sarif(report):
    return json.loads(render_sarif(report, []))


# --------------------------------------------------------------------------- #
# SARIF 2.1.0 structure
# --------------------------------------------------------------------------- #


def test_sarif_top_level(sarif):
    assert sarif["$schema"] == SARIF_SCHEMA
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "cbom-diff"
    assert driver["informationUri"].startswith("https://")


def test_sarif_rules_are_unique_and_known(sarif):
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    assert set(ids) <= set(RULES)
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["defaultConfiguration"]["level"] in ("error", "warning", "note")
        assert 0.0 < float(rule["properties"]["security-severity"]) <= 10.0
        assert re.fullmatch(r"[A-Za-z]+", rule["name"])


def test_sarif_results_reference_rules_by_index(sarif):
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["results"], "enterprise fixture must produce new findings"
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in ("error", "warning", "note")
        assert result["message"]["text"]
        assert result["kind"] == "fail"


def test_sarif_locations_are_valid(sarif):
    for result in sarif["runs"][0]["results"]:
        assert result["locations"]
        for loc in result["locations"]:
            phys = loc["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            assert uri and not uri.startswith("./") and "\\" not in uri
            if "region" in phys:
                assert phys["region"]["startLine"] >= 1


def test_sarif_line_numbers_from_occurrences(sarif):
    ecb = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "CBOM-WEAK-MODE"][0]
    phys = ecb["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == "src/reports/export.py"
    assert phys["region"]["startLine"] == 54


def test_sarif_fingerprints_unique_and_stable(report):
    first = json.loads(render_sarif(report, []))["runs"][0]["results"]
    second = json.loads(render_sarif(report, []))["runs"][0]["results"]
    prints = [r["partialFingerprints"]["cbomDiffFinding/v1"] for r in first]
    assert len(prints) == len(set(prints))
    assert prints == [r["partialFingerprints"]["cbomDiffFinding/v1"] for r in second]


def test_sarif_only_new_findings_by_default(report, sarif):
    results = sarif["runs"][0]["results"]
    assert len(results) == len(report.new_findings)
    assert {r["baselineState"] for r in results} == {"new"}


def test_sarif_all_includes_persisting(report):
    data = json.loads(render_sarif(report, [], include_persisting=True))
    states = [r["baselineState"] for r in data["runs"][0]["results"]]
    assert states.count("unchanged") == len(report.persisting_findings)


def test_sarif_fallback_location_points_into_cbom(tmp_path):
    cur = tmp_path / "cur.json"
    cur.write_text(json.dumps(bom(alg("MD5", "hash", ref="crypto/md5")), indent=2), encoding="utf-8")
    report = analyze(bom(), load(cur), reference_time=REF_TIME, current_path=str(cur))
    result = json.loads(render_sarif(report, []))["runs"][0]["results"][0]
    phys = result["locations"][0]["physicalLocation"]
    assert phys["artifactLocation"]["uri"] == str(cur)
    line = cur.read_text().splitlines()[phys["region"]["startLine"] - 1]
    assert '"crypto/md5"' in line


def test_sarif_empty_when_no_new_findings():
    report = analyze(bom(alg("MD5", "hash")), bom(alg("MD5", "hash")), reference_time=REF_TIME)
    data = json.loads(render_sarif(report, []))
    assert data["runs"][0]["results"] == []
    assert data["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_run_properties(report, sarif):
    props = sarif["runs"][0]["properties"]
    assert props["policy"] == "bsi-tr-02102"
    assert props["scoreDelta"] == report.score_delta
    assert sarif["runs"][0]["automationDetails"]["id"] == "cbom-diff/bsi-tr-02102/"


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #


def test_json_schema_keys(report):
    data = json.loads(render_json(report, ["x"]))
    for key in ("schema_version", "policy", "policy_profile", "baseline_score", "current_score",
                "score_delta", "findings", "remediations", "findings_summary", "hndl", "badge"):
        assert key in data
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["policy"] == {"violated": True, "violations": ["x"]}
    assert data["policy_profile"]["name"] == "bsi-tr-02102"


def test_json_keeps_legacy_keys(report):
    data = json.loads(render_json(report, []))
    for key in ("summary", "added_broken", "added_vulnerable", "added_safe",
                "removed_vulnerable", "removed_broken", "unchanged_count"):
        assert key in data


def test_json_findings_have_status_and_remediation(report):
    data = json.loads(render_json(report, []))
    statuses = {f["status"] for f in data["findings"]}
    assert statuses == {"new", "resolved", "persisting"}
    assert all(f["remediation"] for f in data["findings"])
    assert data["findings_summary"]["new"] == len(report.new_findings)


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #


def test_markdown_structure(report):
    md = render_markdown(report, [])
    assert md.startswith(MARKDOWN_MARKER)
    assert "| Metric | Baseline | Current | Δ |" in md
    assert md.count("<details") == md.count("</details>")
    assert "<summary>🆕 New findings" in md
    assert "Badge: `quantum-readiness |" in md
    assert "Gate: **✅ passed**" in md


def test_markdown_gate_failure_lists_violations(report):
    md = render_markdown(report, ["policy: 3 new finding(s)"])
    assert "❌ failed" in md and "- policy: 3 new finding(s)" in md


@pytest.mark.parametrize("before, after, marker", [
    (bom(alg("RSA", "pke", location="a")), bom(alg("ML-KEM-768", "kem", location="a")), "▲"),
    (bom(alg("ML-KEM-768", "kem", location="a")), bom(alg("RSA", "pke", location="a")), "▼"),
    (bom(), bom(), "± 0"),
])
def test_markdown_delta_badge(before, after, marker):
    md = render_markdown(analyze(before, after, reference_time=REF_TIME), [])
    assert marker in md.splitlines()[3]


def test_markdown_escapes_pipes():
    report = analyze(bom(), bom(alg("RSA|legacy", "pke", location="a|b.py")), reference_time=REF_TIME)
    md = render_markdown(report, [])
    assert "a\\|b.py" in md and "RSA\\|LEGACY" in md


# --------------------------------------------------------------------------- #
# text & dispatcher
# --------------------------------------------------------------------------- #


def test_text_contains_score_findings_and_gate(report):
    text = render_text(report, [])
    assert "Quantum-Readiness-Score:" in text
    assert "Policy profile: bsi-tr-02102" in text
    assert "CBOM-WEAK-MODE" in text and "fix:" in text
    assert "Remediation plan:" in text
    assert text.rstrip().endswith("No policy violation.")


@pytest.mark.parametrize("fmt", FORMATS)
def test_render_dispatch(report, fmt):
    out = render(fmt, report, [])
    assert out
    if fmt in ("json", "sarif"):
        json.loads(out)


def test_render_unknown_format(report):
    with pytest.raises(ValueError):
        render("xml", report, [])
