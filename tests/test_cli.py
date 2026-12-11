import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cbom_diff import __version__
from cbom_diff.cli import EXIT_ERROR, EXIT_OK, EXIT_POLICY_VIOLATION, main

FIXTURES = Path(__file__).parent / "fixtures"
BASELINE = str(FIXTURES / "baseline.json")
CURRENT = str(FIXTURES / "current.json")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def make_bom(tmp_path, name, *algos, spec="1.6"):
    comps = [
        {
            "type": "cryptographic-asset",
            "name": a,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": "unknown"}},
            "evidence": {"occurrences": [{"location": f"src/{a}.py"}]},
        }
        for a in algos
    ]
    p = tmp_path / name
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": spec,
                             "components": comps}), encoding="utf-8")
    return str(p)


# --------------------------------------------------------------------------- #
# success paths
# --------------------------------------------------------------------------- #


def test_text_output_default():
    code, out, err = run(BASELINE, CURRENT)
    assert code == EXIT_OK
    assert "Added quantum-vulnerable algorithms: 1" in out
    assert "ECDSA [signature] @ src/auth/jwt.py" in out
    assert "Added PQC / strong symmetric algorithms: 1" in out
    assert "Removed broken legacy algorithms: 1" in out
    assert "unchanged: 2" in out
    assert "No policy violation." in out
    assert err == ""


def test_json_output():
    code, out, _ = run(BASELINE, CURRENT, "--format", "json")
    assert code == EXIT_OK
    data = json.loads(out)
    assert data["summary"]["added_vulnerable"] == 1
    assert data["summary"]["added_broken"] == 0
    assert data["summary"]["added_safe"] == 1
    assert data["summary"]["removed_broken"] == 1
    assert data["summary"]["removed_vulnerable"] == 1
    assert data["unchanged_count"] == 2
    assert data["added_vulnerable"][0]["name"] == "ECDSA"
    assert data["policy"] == {"violated": False, "violations": []}


def test_identical_files_with_all_policies_pass():
    code, out, _ = run(BASELINE, BASELINE, "--fail-on-regression", "--fail-on-broken")
    assert code == EXIT_OK
    assert "unchanged: 3" in out


# --------------------------------------------------------------------------- #
# policies (exit 1)
# --------------------------------------------------------------------------- #


def test_fail_on_regression_with_added_vulnerable():
    code, out, _ = run(BASELINE, CURRENT, "--fail-on-regression")
    assert code == EXIT_POLICY_VIOLATION
    assert "POLICY VIOLATION" in out


def test_fail_on_broken_ignores_vulnerable_only():
    code, _, _ = run(BASELINE, CURRENT, "--fail-on-broken")
    assert code == EXIT_OK


def test_fail_on_broken_with_added_broken(tmp_path):
    base = make_bom(tmp_path, "b.json", "AES-256")
    cur = make_bom(tmp_path, "c.json", "AES-256", "DES")
    code, out, _ = run(base, cur, "--fail-on-broken", "--format", "json")
    assert code == EXIT_POLICY_VIOLATION
    data = json.loads(out)
    assert data["policy"]["violated"] is True
    assert any("broken" in v for v in data["policy"]["violations"])


def test_fail_on_regression_with_added_broken_only(tmp_path):
    # single DES is broken but not in the quantum-vulnerable list
    base = make_bom(tmp_path, "b.json")
    cur = make_bom(tmp_path, "c.json", "DES")
    assert run(base, cur, "--fail-on-regression")[0] == EXIT_POLICY_VIOLATION


def test_both_flags_report_both_violations(tmp_path):
    base = make_bom(tmp_path, "b.json")
    cur = make_bom(tmp_path, "c.json", "MD5")
    code, out, _ = run(base, cur, "--fail-on-regression", "--fail-on-broken", "--format", "json")
    assert code == EXIT_POLICY_VIOLATION
    assert len(json.loads(out)["policy"]["violations"]) == 2


def test_adding_only_safe_algorithms_passes(tmp_path):
    base = make_bom(tmp_path, "b.json", "RSA-2048")
    cur = make_bom(tmp_path, "c.json", "ML-KEM-768", "X25519MLKEM768", "SHA3-256")
    code, out, _ = run(base, cur, "--fail-on-regression", "--fail-on-broken", "--format", "json")
    assert code == EXIT_OK
    data = json.loads(out)
    assert data["summary"]["added_safe"] == 3
    assert data["summary"]["removed_vulnerable"] == 1


def test_without_flags_regressions_do_not_fail(tmp_path):
    base = make_bom(tmp_path, "b.json")
    cur = make_bom(tmp_path, "c.json", "MD5", "RSA")
    assert run(base, cur)[0] == EXIT_OK


# --------------------------------------------------------------------------- #
# errors (exit 2)
# --------------------------------------------------------------------------- #


def test_missing_file(tmp_path):
    code, out, err = run(str(tmp_path / "missing.json"), CURRENT)
    assert code == EXIT_ERROR
    assert "file not found" in err
    assert out == ""


def test_missing_current_file(tmp_path):
    assert run(BASELINE, str(tmp_path / "missing.json"))[0] == EXIT_ERROR


def test_invalid_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    code, _, err = run(BASELINE, str(bad))
    assert code == EXIT_ERROR
    assert "invalid JSON" in err


def test_non_cyclonedx_document(tmp_path):
    bad = tmp_path / "spdx.json"
    bad.write_text(json.dumps({"bomFormat": "SPDX"}), encoding="utf-8")
    assert run(BASELINE, str(bad))[0] == EXIT_ERROR


@pytest.mark.parametrize(
    "argv",
    [
        [],
        [BASELINE],
        [BASELINE, CURRENT, "--format", "xml"],
        [BASELINE, CURRENT, "--unknown-flag"],
        [BASELINE, CURRENT, "extra"],
    ],
)
def test_bad_arguments(argv, capsys):
    out, err = io.StringIO(), io.StringIO()
    assert main(argv, stdout=out, stderr=err) == EXIT_ERROR
    assert "usage:" in capsys.readouterr().err


def test_help_exits_zero(capsys):
    assert main(["--help"]) == EXIT_OK
    assert "--fail-on-regression" in capsys.readouterr().out


def test_version(capsys):
    assert main(["--version"]) == EXIT_OK
    assert __version__ in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# warnings
# --------------------------------------------------------------------------- #


def test_old_spec_version_warns_but_succeeds(tmp_path):
    base = make_bom(tmp_path, "b.json", "AES-256", spec="1.5")
    code, _, err = run(base, base)
    assert code == EXIT_OK
    assert "warning: baseline" in err
    assert "warning: current" in err


# --------------------------------------------------------------------------- #
# real process
# --------------------------------------------------------------------------- #


def test_python_dash_m_subprocess():
    proc = subprocess.run(
        [sys.executable, "-m", "cbom_diff", BASELINE, CURRENT, "--fail-on-regression",
         "--format", "json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == EXIT_POLICY_VIOLATION
    assert json.loads(proc.stdout)["policy"]["violated"] is True


def test_subprocess_missing_file_exit_2(tmp_path):
    proc = subprocess.run(
        [sys.executable, "-m", "cbom_diff", str(tmp_path / "a.json"), CURRENT],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == EXIT_ERROR


# --------------------------------------------------------------------------- #
# v0.2: policies, scores, formats, outputs
# --------------------------------------------------------------------------- #

ENT_BASE = str(FIXTURES / "enterprise_baseline.json")
ENT_CUR = str(FIXTURES / "enterprise_current.json")
EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "policies"
REF = ["--reference-date", "2026-12-11"]


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "markdown"])
@pytest.mark.parametrize("policy", ["default", "bsi-tr-02102", "nist-cnsa-2.0"])
def test_all_formats_and_profiles(fmt, policy):
    code, out, err = run(ENT_BASE, ENT_CUR, "--format", fmt, "--policy", policy, *REF)
    assert code == EXIT_OK
    assert out.strip()
    if fmt in ("json", "sarif"):
        json.loads(out)


def test_fail_on_policy(tmp_path):
    assert run(ENT_BASE, ENT_CUR, "--policy", "bsi-tr-02102", "--fail-on-policy", *REF)[0] == EXIT_POLICY_VIOLATION


def test_fail_on_policy_without_new_findings_passes():
    assert run(ENT_CUR, ENT_CUR, "--fail-on-policy", *REF)[0] == EXIT_OK


def test_fail_severity_threshold(tmp_path):
    base = make_bom(tmp_path, "b.json")
    cur = make_bom(tmp_path, "c.json", "RSA")  # only a medium CBOM-QV-ALG finding
    assert run(base, cur, "--fail-on-policy", "--fail-severity", "high")[0] == EXIT_OK
    assert run(base, cur, "--fail-on-policy", "--fail-severity", "medium")[0] == EXIT_POLICY_VIOLATION


def test_min_score_gate():
    code, out, _ = run(ENT_BASE, ENT_CUR, "--min-score", "99", "--format", "json", *REF)
    assert code == EXIT_POLICY_VIOLATION
    assert any("below the minimum 99" in v for v in json.loads(out)["policy"]["violations"])
    assert run(ENT_BASE, ENT_CUR, "--min-score", "1", *REF)[0] == EXIT_OK


@pytest.mark.parametrize("value", ["-1", "101", "abc"])
def test_min_score_invalid(value):
    assert run(ENT_BASE, ENT_CUR, "--min-score", value)[0] == EXIT_ERROR


def test_fail_on_score_drop():
    assert run(ENT_CUR, ENT_BASE, "--fail-on-score-drop", *REF)[0] == EXIT_POLICY_VIOLATION
    assert run(ENT_BASE, ENT_CUR, "--fail-on-score-drop", *REF)[0] == EXIT_OK


def test_policy_file_implies_custom():
    code, out, _ = run(ENT_BASE, ENT_CUR, "--policy-file", str(EXAMPLES / "custom-example.json"),
                       "--format", "json", *REF)
    assert code == EXIT_OK
    assert json.loads(out)["policy_profile"]["name"] == "acme-corp-2027"


def test_custom_without_file_is_usage_error():
    code, _, err = run(ENT_BASE, ENT_CUR, "--policy", "custom")
    assert code == EXIT_ERROR and "--policy-file" in err


def test_invalid_policy_file(tmp_path):
    bad = tmp_path / "p.json"
    bad.write_text('{"min_key_sizes": {"RSA": -1}}', encoding="utf-8")
    code, _, err = run(ENT_BASE, ENT_CUR, "--policy-file", str(bad))
    assert code == EXIT_ERROR and "positive integer" in err


def test_unknown_policy_name_is_usage_error():
    assert run(ENT_BASE, ENT_CUR, "--policy", "pci-dss")[0] == EXIT_ERROR


def test_invalid_reference_date():
    code, _, err = run(ENT_BASE, ENT_CUR, "--reference-date", "soon")
    assert code == EXIT_ERROR and "reference-date" in err


def test_negative_mosca_value():
    assert run(ENT_BASE, ENT_CUR, "--crqc-years", "-3")[0] == EXIT_ERROR


def test_mosca_parameters_reach_report():
    code, out, _ = run(ENT_BASE, ENT_CUR, "--format", "json", "--data-shelf-life", "1",
                       "--migration-time", "1", "--crqc-years", "30", *REF)
    mosca = json.loads(out)["hndl"]["mosca"]
    assert mosca["at_risk"] is False and mosca["margin_years"] == 28


def test_output_files(tmp_path):
    main_out = tmp_path / "report.txt"
    code, out, _ = run(ENT_BASE, ENT_CUR, "-o", str(main_out), "--json-output", str(tmp_path / "r.json"),
                       "--sarif-output", str(tmp_path / "r.sarif"), "--markdown-output", str(tmp_path / "r.md"),
                       *REF)
    assert code == EXIT_OK
    assert out == ""
    assert "Quantum-Readiness-Score" in main_out.read_text()
    assert json.loads((tmp_path / "r.json").read_text())["schema_version"] == "2.0"
    assert json.loads((tmp_path / "r.sarif").read_text())["version"] == "2.1.0"
    assert (tmp_path / "r.md").read_text().startswith("<!-- cbom-diff:report -->")


def test_unwritable_output_is_error(tmp_path):
    target = tmp_path / "missing-dir" / "r.json"
    code, _, err = run(ENT_BASE, ENT_CUR, "--json-output", str(target))
    assert code == EXIT_ERROR and "cannot write" in err


def test_list_policies():
    code, out, _ = run("--list-policies")
    assert code == EXIT_OK
    for name in ("default", "bsi-tr-02102", "nist-cnsa-2.0", "custom"):
        assert name in out


def test_legacy_gates_unchanged_with_new_profiles():
    # --fail-on-regression keeps its 0.1 semantics regardless of --policy
    code, out, _ = run(BASELINE, CURRENT, "--fail-on-regression", "--policy", "nist-cnsa-2.0", "--format", "json")
    assert code == EXIT_POLICY_VIOLATION
    assert json.loads(out)["policy"]["violations"][0].startswith("regression:")


def test_parser_warnings_go_to_stderr(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "cryptographic-asset", "bom-ref": "c", "name": "cert",
         "cryptoProperties": {"assetType": "certificate",
                              "certificateProperties": {"signatureAlgorithmRef": "nope"}}}]}))
    code, _, err = run(str(p), str(p))
    assert code == EXIT_OK
    assert "unresolved reference 'nope'" in err


def test_crypto_asset_type_alias_in_cli(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
        {"type": "crypto-asset", "name": "MD5", "cryptoProperties": {"assetType": "algorithm"}}]}))
    base = make_bom(tmp_path, "b.json")
    assert run(base, str(p), "--fail-on-broken")[0] == EXIT_POLICY_VIOLATION
