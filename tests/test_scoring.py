import json
from datetime import datetime, timezone

import pytest

from conftest import FIXTURES, REF_TIME, alg, bom, cert, proto, rcm
from cbom_diff.analysis import analyze
from cbom_diff.parser import parse_bom
from cbom_diff.policies import Finding, get_policy
from cbom_diff.scoring import (
    MoscaParams,
    aggregate_remediations,
    asset_readiness,
    compute_score,
    hndl_level,
    hndl_weight,
    remediation_for,
)


def score(doc, with_hygiene=True):
    parsed = parse_bom(doc)
    hygiene = get_policy().evaluate(parsed, REF_TIME) if with_hygiene else ()
    return compute_score(parsed, hygiene, reference_time=REF_TIME).score


def asset(doc, index=0):
    return parse_bom(doc).assets[index]


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# score
# --------------------------------------------------------------------------- #


def test_empty_cbom_scores_100():
    assert score(bom()) == 100


def test_all_safe_scores_100():
    assert score(bom(alg("ML-KEM-1024", "kem"), alg("AES-256-GCM", "ae"), alg("SHA-384", "hash"))) == 100


def test_all_broken_scores_0():
    assert score(bom(alg("MD5", "hash"), alg("RC4", "stream-cipher"))) == 0


def test_score_is_deterministic():
    doc = load("enterprise_current.json")
    assert len({score(doc) for _ in range(5)}) == 1


def test_score_is_independent_of_policy_profile():
    base, cur = load("enterprise_baseline.json"), load("enterprise_current.json")
    scores = {
        name: (r.baseline_score.score, r.current_score.score)
        for name in ("default", "bsi-tr-02102", "nist-cnsa-2.0")
        for r in [analyze(base, cur, get_policy(name), reference_time=REF_TIME)]
    }
    assert len(set(scores.values())) == 1


def test_key_exchange_weighs_more_than_hash():
    # same categories, different HNDL weight -> different scores
    vulnerable_kex = score(bom(alg("ECDH", "key-agree", location="a"), alg("SHA-384", "hash", location="b")))
    vulnerable_sig = score(bom(alg("ECDSA", "signature", location="a"), alg("SHA-384", "hash", location="b")))
    assert vulnerable_kex < vulnerable_sig


@pytest.mark.parametrize("doc, weight", [
    (bom(alg("ECDH", "key-agree")), 3.0),
    (bom(alg("ML-KEM-768", "kem")), 3.0),
    (bom(proto("p", "1.3")), 3.0),
    (bom(rcm("k", "private-key")), 2.0),
    (bom(alg("ECDSA", "signature")), 1.5),
    (bom(cert("c")), 1.5),
    (bom(alg("AES-256-GCM", "ae")), 1.5),
    (bom(alg("SHA-256", "hash")), 1.0),
])
def test_hndl_weights(doc, weight):
    assert hndl_weight(asset(doc)) == weight


def test_implemented_only_assets_weigh_less():
    doc = bom(alg("MD5", "hash", ref="m"), dependencies=[{"ref": "lib", "provides": ["m"]}])
    assert hndl_weight(asset(doc)) == pytest.approx(0.25)


def test_implemented_only_broken_hurts_less_than_used():
    used = bom(alg("ML-KEM-768", "kem", ref="k"), alg("MD5", "hash", ref="m"),
               dependencies=[{"ref": "app", "dependsOn": ["k", "m"]}])
    implemented = bom(alg("ML-KEM-768", "kem", ref="k"), alg("MD5", "hash", ref="m"),
                      dependencies=[{"ref": "app", "dependsOn": ["k"]}, {"ref": "lib", "provides": ["m"]}])
    assert score(implemented) > score(used)


def test_ecb_lowers_score_of_aes256():
    assert score(bom(alg("AES-256-ECB", "block-cipher"))) < score(bom(alg("AES-256-GCM", "ae")))


def test_category_findings_do_not_double_penalise():
    a = asset(bom(alg("RSA", "pke")))
    qv = Finding("CBOM-QV-ALG", "medium", "x", a)
    assert asset_readiness(a, [qv]) == asset_readiness(a, [])
    assert asset_readiness(a, [Finding("CBOM-WEAK-PADDING", "high", "x", a)]) == pytest.approx(0.125)


def test_score_breakdown():
    parsed = parse_bom(bom(alg("MD5", "hash"), alg("RSA", "pke"), alg("AES-256", "ae"), alg("AES-128", "ae")))
    result = compute_score(parsed, reference_time=REF_TIME)
    assert result.by_category == {"pqc_or_symmetric_safe": 1, "quantum_vulnerable": 1,
                                  "broken_legacy": 1, "unclassified": 1}
    assert result.to_dict()["asset_count"] == 4


def test_score_delta_on_enterprise_fixtures():
    report = analyze(load("enterprise_baseline.json"), load("enterprise_current.json"), reference_time=REF_TIME)
    assert report.score_delta == report.current_score.score - report.baseline_score.score
    assert report.score_delta > 0  # RSA -> X25519MLKEM768, TLS 1.3 hybrid, SHA-1 removed


def test_score_drops_on_regression():
    report = analyze(bom(alg("ML-KEM-768", "kem", location="a")),
                     bom(alg("ML-KEM-768", "kem", location="a"), alg("RSA", "pke", location="b")),
                     reference_time=REF_TIME)
    assert report.score_delta < 0


# --------------------------------------------------------------------------- #
# Mosca / HNDL
# --------------------------------------------------------------------------- #


def test_mosca_inequality():
    assert MoscaParams(10, 5, 12).at_risk is True
    assert MoscaParams(10, 5, 12).margin_years == -3
    assert MoscaParams(2, 3, 15).at_risk is False
    assert MoscaParams(5, 5, 10).at_risk is False  # equality is not "greater than"


@pytest.mark.parametrize("bad", [-1, float("nan"), "10"])
def test_mosca_rejects_invalid_values(bad):
    with pytest.raises(ValueError):
        MoscaParams(bad, 5, 12)


def test_hndl_vulnerable_key_exchange_depends_on_mosca():
    a = asset(bom(alg("ECDH", "key-agree")))
    assert hndl_level(a, MoscaParams(10, 5, 12)) == "high"
    assert hndl_level(a, MoscaParams(1, 1, 20)) == "medium"


@pytest.mark.parametrize("doc, level", [
    (bom(alg("ML-KEM-768", "kem")), "none"),
    (bom(alg("RSA-1024", "pke")), "high"),
    (bom(alg("DES", "block-cipher")), "high"),
    (bom(alg("AES-128-GCM", "ae")), "low"),
    (bom(alg("ECDSA", "signature")), "low"),
    (bom(alg("SHA-224", "hash")), "none"),
    (bom(proto("p", "1.3", groups=["x25519"])), "high"),
    (bom(proto("p", "1.3", groups=["X25519MLKEM768"])), "none"),
])
def test_hndl_levels(doc, level):
    assert hndl_level(asset(doc), MoscaParams(), REF_TIME) == level


def test_long_lived_vulnerable_certificate_is_medium():
    doc = bom(alg("ECDSA", "signature", ref="sig"),
              cert("c", sig="sig", not_after="2045-01-01"), cert("d", sig="sig", not_after="2027-01-01"))
    parsed = parse_bom(doc)
    assert hndl_level(parsed.by_ref["c"], MoscaParams(), REF_TIME) == "medium"
    assert hndl_level(parsed.by_ref["d"], MoscaParams(), REF_TIME) == "low"


def test_hndl_downgraded_for_implemented_only():
    doc = bom(alg("ECDH", "key-agree", ref="e"), dependencies=[{"ref": "lib", "provides": ["e"]}])
    assert hndl_level(asset(doc), MoscaParams(10, 5, 12)) == "medium"


def test_hndl_summary_lists_new_high_risk_assets():
    report = analyze(bom(), bom(alg("ECDH", "key-agree", location="kex.py")), reference_time=REF_TIME)
    assert report.hndl_summary()["new_high_risk_assets"] == ["ECDH"]
    assert report.hndl_summary()["mosca"]["at_risk"] is True


# --------------------------------------------------------------------------- #
# remediation
# --------------------------------------------------------------------------- #


def _finding(rule_id, doc, index=0):
    return Finding(rule_id, "medium", "msg", asset(doc, index))


def test_rsa_key_exchange_remediation():
    f = _finding("CBOM-QV-ALG", bom(alg("RSA-2048", "pke")))
    assert "X25519MLKEM768" in remediation_for(f)


def test_rsa_signature_remediation():
    text = remediation_for(_finding("CBOM-QV-ALG", bom(alg("RSA-2048", "signature"))))
    assert "Ed25519 + ML-DSA-65" in text and "SLH-DSA" in text


def test_cnsa_remediation_targets():
    assert "ML-KEM-1024" in remediation_for(_finding("CBOM-QV-ALG", bom(alg("ECDH", "key-agree"))), "cnsa")
    assert "ML-DSA-87" in remediation_for(_finding("CBOM-QV-ALG", bom(alg("ECDSA", "signature"))), "cnsa")
    assert "SHA-384" in remediation_for(_finding("CBOM-BROKEN-ALG", bom(alg("SHA-1", "hash"))), "cnsa")


def test_bsi_remediation_mentions_hybrid():
    text = remediation_for(_finding("CBOM-HYBRID-REQUIRED", bom(alg("ECDH", "key-agree"))), "bsi")
    assert "ML-KEM-1024" in text and "hybrid" in text


@pytest.mark.parametrize("rule_id, doc, needle", [
    ("CBOM-WEAK-MODE", bom(alg("AES-256-ECB", "block-cipher")), "instead of ECB"),
    ("CBOM-WEAK-PADDING", bom(alg("RSA-PKCS1-1.5", "pke")), "RSA-OAEP"),
    ("CBOM-CBC-NO-MAC", bom(alg("AES-256-CBC", "block-cipher")), "encrypt-then-MAC"),
    ("CBOM-TLS-VERSION", bom(proto("p", "1.0")), "TLS 1.3"),
    ("CBOM-TLS-WEAK-SUITE", bom(proto("p", "1.2")), "TLS_AES_256_GCM_SHA384"),
    ("CBOM-CERT-EXPIRED", bom(cert("c")), "Renew"),
    ("CBOM-CERT-QV", bom(cert("c")), "ML-DSA"),
    ("CBOM-KEY-COMPROMISED", bom(rcm("k")), "Revoke"),
    ("CBOM-HARDCODED-SECRET", bom(rcm("k", "password")), "secrets manager"),
    ("CBOM-KEY-SIZE", bom(alg("RSA-2048", "pke")), "RSA >= 3072"),
    ("CBOM-PQC-NOT-HYBRID", bom(alg("ML-KEM-768", "kem")), "X25519MLKEM768"),
])
def test_remediation_per_rule(rule_id, doc, needle):
    assert needle in remediation_for(_finding(rule_id, doc))


def test_aggregate_remediations_groups_and_sorts():
    doc = bom(alg("RSA", "pke", location="a"), alg("ECDH", "key-agree", location="b"), alg("MD5", "hash", location="c"))
    parsed = parse_bom(doc)
    found = get_policy().evaluate(parsed, REF_TIME)
    for f in found:
        f.remediation = remediation_for(f)
    plan = aggregate_remediations(found)
    assert plan[0]["severity"] == "critical"  # MD5 first
    assert sum(item["count"] for item in plan) == len(found)
    assert all(item["rule_ids"] for item in plan)


def test_badge_payload():
    report = analyze(bom(), bom(alg("ML-KEM-768", "kem")), reference_time=REF_TIME)
    badge = report.badge()
    assert badge["schemaVersion"] == 1
    assert badge["message"] == "100/100 (+0)"
    assert badge["color"] == "brightgreen"


def test_reference_time_naive_is_treated_as_utc():
    report = analyze(bom(), bom(cert("c", not_after="2026-06-01")), reference_time=datetime(2026, 12, 11))
    assert report.reference_time.tzinfo == timezone.utc
    assert any(f.rule_id == "CBOM-CERT-EXPIRED" for f in report.new_findings)
