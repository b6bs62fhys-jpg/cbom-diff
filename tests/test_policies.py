import json
from pathlib import Path

import pytest

from conftest import REF_TIME, alg, bom, cert, proto, rcm
from cbom_diff.parser import parse_bom
from cbom_diff.policies import (
    BUILTIN_POLICIES,
    RULES,
    SEVERITIES,
    PolicyError,
    get_policy,
    load_policy_file,
    matches,
    severity_at_least,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "policies"


def findings(doc, policy="default", **kwargs):
    pol = policy if not isinstance(policy, str) else get_policy(policy)
    return pol.evaluate(parse_bom(doc), kwargs.get("now", REF_TIME))


def rules(doc, policy="default"):
    return {f.rule_id for f in findings(doc, policy)}


def by_rule(doc, rule_id, policy="default"):
    hits = [f for f in findings(doc, policy) if f.rule_id == rule_id]
    assert hits, f"expected {rule_id}"
    return hits[0]


def write_policy(tmp_path, data, name="policy.json"):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- #
# loading & validation
# --------------------------------------------------------------------------- #


def test_builtin_profiles():
    assert set(BUILTIN_POLICIES) == {"default", "bsi-tr-02102", "nist-cnsa-2.0"}
    for name in BUILTIN_POLICIES:
        assert get_policy(name).name == name


def test_unknown_profile():
    with pytest.raises(PolicyError, match="unknown policy"):
        get_policy("iso-27001")


def test_custom_requires_file():
    with pytest.raises(PolicyError, match="requires --policy-file"):
        get_policy("custom")


def test_file_with_builtin_profile_is_rejected(tmp_path):
    with pytest.raises(PolicyError, match="only be used with --policy custom"):
        get_policy("default", write_policy(tmp_path, {}))


@pytest.mark.parametrize("name", ["bsi-tr-02102", "nist-cnsa-2.0"])
def test_example_files_match_builtin_profiles(name):
    data = json.loads((EXAMPLES / f"{name}.json").read_text(encoding="utf-8"))
    assert data == BUILTIN_POLICIES[name]
    assert load_policy_file(EXAMPLES / f"{name}.json").spec == get_policy(name).spec


def test_custom_example_file_loads():
    policy = load_policy_file(EXAMPLES / "custom-example.json")
    assert policy.name == "acme-corp-2027"
    assert policy.spec["min_key_sizes"]["RSA"] == 3072
    assert policy.spec["forbidden_modes"] == ["ECB"]  # inherited via extends


@pytest.mark.parametrize(
    "data, message",
    [
        ([], "must be a JSON object"),
        ({"alowed": []}, "unknown policy key"),
        ({"extends": "pci"}, "'extends' must be one of"),
        ({"schema": "v0"}, "unsupported schema"),
        ({"allowed": "AES"}, "list of strings"),
        ({"classification": "yes"}, "true or false"),
        ({"min_key_sizes": {"RSA": "3000"}}, "positive integer"),
        ({"min_key_sizes": {"ElGamal": 2048}}, "family must be one of"),
        ({"min_key_sizes": []}, "must be an object"),
        ({"severity_overrides": {"CBOM-NOPE": "high"}}, "unknown rule id"),
        ({"severity_overrides": {"CBOM-QV-ALG": "urgent"}}, "invalid severity"),
        ({"min_tls_version": "banana"}, "invalid min_tls_version"),
        ({"forbidden": [{"severity": "high"}]}, "need a 'pattern'"),
        ({"forbidden": [{"pattern": "MD5", "severity": "fatal"}]}, "invalid severity"),
        ({"forbidden": [{"pattern": "MD5", "why": "x"}]}, "unknown forbidden key"),
        ({"remediation_profile": "nsa"}, "remediation_profile"),
        ({"name": 5}, "must be a string"),
    ],
)
def test_invalid_policy_files(tmp_path, data, message):
    with pytest.raises(PolicyError, match=message):
        load_policy_file(write_policy(tmp_path, data))


def test_policy_file_missing_and_invalid_json(tmp_path):
    with pytest.raises(PolicyError, match="not found"):
        load_policy_file(tmp_path / "nope.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(PolicyError, match="invalid JSON"):
        load_policy_file(bad)


def test_severity_helpers():
    assert SEVERITIES[0] == "info" and SEVERITIES[-1] == "critical"
    assert severity_at_least("high", "medium")
    assert not severity_at_least("low", "medium")


@pytest.mark.parametrize(
    "pattern, subject, expected",
    [("AES-256*", "aes_256_gcm", True), ("AES-256*", "AES-128-GCM", False), ("SHA-384", "SHA384", True),
     ("SHA-512", "SHA-512/256", False), ("*MLKEM1024*", "SecP384r1MLKEM1024", True),
     ("ML-KEM-1024*", "ML-KEM-768", False), ("SPHINCS+*", "SPHINCS+-SHAKE-256f", True)],
)
def test_matches(pattern, subject, expected):
    assert matches(pattern, subject) is expected


def test_every_rule_has_valid_default_severity():
    for rule in RULES.values():
        assert rule.severity in SEVERITIES
        assert rule.title and rule.description


# --------------------------------------------------------------------------- #
# default profile
# --------------------------------------------------------------------------- #


def test_default_broken_and_vulnerable():
    doc = bom(alg("MD5", "hash", ref="a"), alg("RSA-2048", "pke", ref="b"), alg("AES-256-GCM", "ae", ref="c"))
    result = findings(doc)
    assert {(f.rule_id, f.asset.name) for f in result} == {
        ("CBOM-BROKEN-ALG", "MD5"), ("CBOM-QV-ALG", "RSA-2048")}
    assert result[0].severity == "critical"  # sorted most severe first


def test_ecb_trap_flagged_even_for_aes256():
    f = by_rule(bom(alg("AES-256-ECB", "block-cipher")), "CBOM-WEAK-MODE")
    assert f.severity == "high"
    assert "ECB" in f.message


def test_ecb_via_declared_mode():
    assert "CBOM-WEAK-MODE" in rules(bom(alg("AES", "block-cipher", parameterSetIdentifier="256", mode="ecb")))


def test_pkcs1v15_padding_flagged():
    f = by_rule(bom(alg("RSA-PKCS1-1.5", "pke", parameterSetIdentifier="4096")), "CBOM-WEAK-PADDING")
    assert f.severity == "high"


def test_oaep_padding_not_flagged():
    assert "CBOM-WEAK-PADDING" not in rules(bom(alg("RSA-OAEP", "pke")))


def test_default_does_not_require_mac_for_cbc():
    assert "CBOM-CBC-NO-MAC" not in rules(bom(alg("AES-256-CBC", "block-cipher")))


@pytest.mark.parametrize("version, severity", [("SSLv3", "critical"), ("1.0", "high"), ("1.1", "high")])
def test_insecure_tls_versions(version, severity):
    assert by_rule(bom(proto("p", version, groups=["X25519MLKEM768"])), "CBOM-TLS-VERSION").severity == severity


def test_tls12_with_hybrid_group_is_clean():
    assert rules(bom(proto("p", "1.2", groups=["X25519MLKEM768"]))) == set()


def test_tls_without_pqc_group():
    f = by_rule(bom(proto("p", "1.3", groups=["x25519"])), "CBOM-TLS-NO-PQC-GROUP")
    assert "x25519" in f.message


def test_tls_without_declared_groups():
    f = by_rule(bom(proto("p", "1.3")), "CBOM-TLS-NO-PQC-GROUP")
    assert "none declared" in f.message


def test_weak_cipher_suite():
    doc = bom(proto("p", "1.2", suites=["TLS_RSA_WITH_RC4_128_SHA", "TLS_AES_256_GCM_SHA384"],
                    groups=["X25519MLKEM768"]))
    f = by_rule(doc, "CBOM-TLS-WEAK-SUITE")
    assert "RC4" in f.message and "TLS_AES_256_GCM_SHA384" not in f.message


def test_ssh_v1_flagged():
    assert "CBOM-SSH-VERSION" in rules(bom(proto("p", "1.5", ptype="ssh", name="SSH")))
    assert "CBOM-SSH-VERSION" not in rules(bom(proto("p", "2.0", ptype="ssh", name="SSH")))


def test_expired_certificate():
    f = by_rule(bom(cert("c", subject="CN=old", not_after="2026-01-01")), "CBOM-CERT-EXPIRED")
    assert "CN=old" in f.message and "2026-01-01" in f.message


def test_certificate_expiry_uses_reference_time():
    doc = bom(cert("c", not_after="2026-01-01"))
    early = get_policy().evaluate(parse_bom(doc), REF_TIME.replace(year=2025))
    assert not [f for f in early if f.rule_id == "CBOM-CERT-EXPIRED"]


def test_certificate_not_yet_valid():
    assert by_rule(bom(cert("c", not_before="2027-06-01")), "CBOM-CERT-NOT-YET-VALID").severity == "medium"


def test_certificate_weak_signature_is_critical():
    doc = bom(alg("SHA1withRSA", "signature", ref="sig"), cert("c", sig="sig"))
    assert by_rule(doc, "CBOM-CERT-WEAK-SIG").severity == "critical"


def test_certificate_quantum_vulnerable():
    doc = bom(alg("ECDSA-P256", "signature", ref="sig"), cert("c", sig="sig"))
    assert "CBOM-CERT-QV" in rules(doc)
    assert "CBOM-CERT-WEAK-SIG" not in rules(doc)


@pytest.mark.parametrize("state, rule, severity", [
    ("compromised", "CBOM-KEY-COMPROMISED", "critical"),
    ("deactivated", "CBOM-KEY-INACTIVE", "medium"),
    ("suspended", "CBOM-KEY-INACTIVE", "medium"),
    ("destroyed", "CBOM-KEY-INACTIVE", "low"),
])
def test_key_states(state, rule, severity):
    assert by_rule(bom(rcm("k", state=state)), rule).severity == severity


def test_active_key_is_clean():
    assert rules(bom(rcm("k", state="active"))) == set()


def test_expired_key_material():
    assert "CBOM-KEY-EXPIRED" in rules(bom(rcm("k", expirationDate="2025-12-31T00:00:00Z")))


@pytest.mark.parametrize("mtype", ["password", "token", "credential", "secret"])
def test_hardcoded_secret(mtype):
    assert "CBOM-HARDCODED-SECRET" in rules(bom(rcm("s", mtype, value="hunter2")))


def test_secret_without_value_is_fine():
    assert "CBOM-HARDCODED-SECRET" not in rules(bom(rcm("s", "password")))


@pytest.mark.parametrize("algorithm, mtype, size, flagged", [
    ("RSA", "private-key", 1024, True), ("RSA", "private-key", 2048, False),
    ("ECDH", "private-key", 192, True), ("AES-256-GCM", "secret-key", 64, True),
    ("AES-256-GCM", "secret-key", 256, False), ("ML-KEM-768", "private-key", 2400, False),
])
def test_weak_key_material_size(algorithm, mtype, size, flagged):
    doc = bom(alg(algorithm, ref="a"), rcm("k", mtype, size=size, alg_ref="a"))
    assert ("CBOM-KEY-WEAK-SIZE" in rules(doc)) is flagged


def test_implemented_only_assets_are_downgraded():
    doc = bom(alg("MD5", "hash", ref="md5"),
              dependencies=[{"ref": "openssl", "provides": ["md5"]}])
    f = by_rule(doc, "CBOM-BROKEN-ALG")
    assert f.severity == "high"  # critical -> high
    assert "only implemented by openssl" in f.message


def test_used_assets_keep_severity():
    doc = bom(alg("MD5", "hash", ref="md5"),
              dependencies=[{"ref": "app", "dependsOn": ["md5"]}, {"ref": "openssl", "provides": ["md5"]}])
    assert by_rule(doc, "CBOM-BROKEN-ALG").severity == "critical"


def test_ignore_implemented_only(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"extends": "default", "ignore_implemented_only": True}))
    doc = bom(alg("MD5", "hash", ref="md5"), dependencies=[{"ref": "openssl", "provides": ["md5"]}])
    assert findings(doc, policy) == []


def test_one_finding_per_rule_and_asset():
    doc = bom(alg("RSA", "pke", location="a.py"), alg("rsa", "pke", location="a.py"))
    assert len([f for f in findings(doc) if f.rule_id == "CBOM-QV-ALG"]) == 1


# --------------------------------------------------------------------------- #
# BSI TR-02102
# --------------------------------------------------------------------------- #

BSI = "bsi-tr-02102"


@pytest.mark.parametrize("name, param, flagged", [
    ("RSA", "2048", True), ("RSA", "3072", False), ("DH", "2048", True), ("FFDHE4096", None, False),
])
def test_bsi_rsa_dh_minimum(name, param, flagged):
    props = {"parameterSetIdentifier": param} if param else {}
    doc = bom(alg(name, "key-agree", **props))
    assert ("CBOM-KEY-SIZE" in rules(doc, BSI)) is flagged


@pytest.mark.parametrize("curve, flagged", [("secp224r1", True), ("secp256r1", False),
                                            ("brainpoolP256r1", False), ("X25519", False)])
def test_bsi_ecc_minimum(curve, flagged):
    doc = bom(alg("ECDSA", "signature", curve=curve))
    assert ("CBOM-KEY-SIZE" in rules(doc, BSI)) is flagged


def test_bsi_unknown_key_size():
    assert by_rule(bom(alg("RSA", "pke")), "CBOM-KEY-SIZE-UNKNOWN", BSI).severity == "low"


def test_bsi_cbc_without_mac():
    assert "CBOM-CBC-NO-MAC" in rules(bom(alg("AES-256-CBC", "block-cipher", location="x.py")), BSI)


def test_bsi_cbc_with_mac_ok():
    doc = bom(alg("AES-256-CBC", "block-cipher", location="x.py"), alg("HMAC-SHA256", "mac", location="x.py"))
    assert "CBOM-CBC-NO-MAC" not in rules(doc, BSI)


def test_bsi_requires_hybrid_key_exchange():
    f = by_rule(bom(alg("ECDH", "key-agree", curve="P-384")), "CBOM-HYBRID-REQUIRED", BSI)
    assert f.severity == "high"


def test_bsi_requires_hybrid_signatures():
    assert "CBOM-HYBRID-REQUIRED" in rules(bom(alg("ECDSA", "signature", curve="P-384")), BSI)


def test_bsi_pure_pqc_should_be_hybrid():
    assert by_rule(bom(alg("ML-KEM-1024", "kem")), "CBOM-PQC-NOT-HYBRID", BSI).severity == "medium"


def test_bsi_hybrid_kem_is_fine():
    assert rules(bom(alg("X25519MLKEM768", "kem")), BSI) == set()


@pytest.mark.parametrize("name", ["SLH-DSA-SHA2-256s", "XMSS-SHA2_10_256", "LMS-SHA256-M32-H10"])
def test_bsi_hash_based_signatures_exempt_from_hybrid(name):
    assert rules(bom(alg(name, "signature")), BSI) == set()


def test_bsi_tls_no_pqc_group_is_high():
    assert by_rule(bom(proto("p", "1.3", groups=["x25519"])), "CBOM-TLS-NO-PQC-GROUP", BSI).severity == "high"


def test_bsi_sha1_and_ecb():
    got = rules(bom(alg("SHA-1", "hash"), alg("AES-256-ECB", "block-cipher")), BSI)
    assert {"CBOM-BROKEN-ALG", "CBOM-WEAK-MODE"} <= got


def test_bsi_certificate_key_size():
    doc = bom(alg("SHA256withRSA", "signature", ref="sig"), alg("RSA", "pke", ref="rsa"),
              rcm("k", size=2048, alg_ref="rsa"), cert("c", sig="sig", key="k"))
    hits = [f for f in findings(doc, BSI) if f.rule_id == "CBOM-KEY-SIZE" and f.asset.asset_type == "certificate"]
    assert hits and "2048" in hits[0].message


# --------------------------------------------------------------------------- #
# CNSA 2.0
# --------------------------------------------------------------------------- #

CNSA = "nist-cnsa-2.0"


@pytest.mark.parametrize("name, props, allowed", [
    ("AES-256-GCM", {}, True), ("AES", {"parameterSetIdentifier": "256"}, True),
    ("AES-128-GCM", {}, False), ("ChaCha20-Poly1305", {}, False),
    ("SHA-384", {}, True), ("SHA-512", {}, True), ("SHA-256", {}, False), ("SHA3-512", {}, False),
    ("ML-KEM-1024", {}, True), ("ML-KEM", {"parameterSetIdentifier": "1024"}, True),
    ("ML-KEM-768", {}, False), ("X25519MLKEM768", {}, False),
    ("ML-DSA-87", {}, True), ("ML-DSA-65", {}, False),
    ("SLH-DSA-SHA2-256s", {}, True), ("LMS-SHA256-M32-H10", {}, True), ("XMSS-SHA2_20_256", {}, True),
    ("HMAC-SHA-384", {}, True), ("HMAC-SHA256", {}, False),
])
def test_cnsa_allowlist(name, props, allowed):
    got = rules(bom(alg(name, **props)), CNSA)
    assert ("CBOM-ALG-NOT-ALLOWED" not in got) is allowed


def test_cnsa_quantum_vulnerable_is_high():
    assert by_rule(bom(alg("RSA-4096", "pke")), "CBOM-QV-ALG", CNSA).severity == "high"


def test_cnsa_requires_tls13():
    f = by_rule(bom(proto("p", "1.2", groups=["MLKEM1024"])), "CBOM-TLS-VERSION", CNSA)
    assert "minimum is TLS 1.3" in f.message


def test_cnsa_tls_groups_and_suites():
    doc = bom(proto("p", "1.3", suites=["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
                    groups=["X25519MLKEM768", "SecP384r1MLKEM1024"]))
    got = {f.rule_id: f for f in findings(doc, CNSA)}
    assert "X25519MLKEM768" in got["CBOM-TLS-GROUP-NOT-ALLOWED"].message
    assert "SecP384r1MLKEM1024" not in got["CBOM-TLS-GROUP-NOT-ALLOWED"].message
    assert "TLS_AES_128_GCM_SHA256" in got["CBOM-TLS-SUITE-NOT-ALLOWED"].message
    assert "CBOM-TLS-NO-PQC-GROUP" not in got


def test_cnsa_compliant_tls():
    doc = bom(proto("p", "1.3", suites=["TLS_AES_256_GCM_SHA384"], groups=["MLKEM1024"]))
    assert rules(doc, CNSA) == set()


def test_cnsa_certificate_signature_allowlist():
    doc = bom(alg("ML-DSA-65", "signature", ref="sig"), cert("c", sig="sig"))
    assert any(f.rule_id == "CBOM-ALG-NOT-ALLOWED" and f.asset.asset_type == "certificate"
               for f in findings(doc, CNSA))


# --------------------------------------------------------------------------- #
# custom
# --------------------------------------------------------------------------- #


def test_custom_forbidden_with_reason_and_severity(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {
        "name": "corp", "classification": False,
        "forbidden": [{"pattern": "*SHA1*", "severity": "critical", "reason": "banned"}, "BLOWFISH*"],
    }))
    doc = bom(alg("HMAC-SHA1", "mac", ref="a"), alg("Blowfish", "block-cipher", ref="b"))
    got = {f.asset.name: f for f in findings(doc, policy)}
    assert got["HMAC-SHA1"].severity == "critical" and "banned" in got["HMAC-SHA1"].message
    assert got["BLOWFISH"].severity == "high"
    assert all(f.rule_id == "CBOM-ALG-FORBIDDEN" for f in got.values())


def test_custom_allowlist(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"allowed": ["AES-256*"], "classification": False}))
    got = [f.asset.name for f in findings(bom(alg("AES-256-GCM"), alg("AES-128-GCM")), policy)
           if f.rule_id == "CBOM-ALG-NOT-ALLOWED"]
    assert got == ["AES-128-GCM"]


def test_custom_hybrid_by_algorithm_pattern(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"require_hybrid": ["X25519"]}))
    assert "CBOM-HYBRID-REQUIRED" in rules(bom(alg("X25519", "key-agree")), policy)
    assert "CBOM-HYBRID-REQUIRED" not in rules(bom(alg("ECDH", "key-agree")), policy)


def test_custom_severity_override(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"severity_overrides": {"CBOM-QV-ALG": "critical"}}))
    assert by_rule(bom(alg("RSA", "pke")), "CBOM-QV-ALG", policy).severity == "critical"


def test_custom_without_classification(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"classification": False}))
    assert rules(bom(alg("MD5", "hash"), alg("RSA", "pke")), policy) == set()


def test_custom_extends_bsi(tmp_path):
    policy = load_policy_file(write_policy(tmp_path, {"extends": "bsi-tr-02102", "name": "bsi-plus",
                                                      "min_key_sizes": {"RSA": 4096}}))
    assert policy.name == "bsi-plus"
    assert policy.spec["cbc_requires_mac"] is True
    assert "CBOM-KEY-SIZE" in rules(bom(alg("RSA", "pke", parameterSetIdentifier="3072")), policy)
