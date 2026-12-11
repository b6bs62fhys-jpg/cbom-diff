from datetime import datetime, timezone

import pytest

from conftest import alg, bom, cert, proto, rcm
from cbom_diff.engine import BROKEN, SAFE, VULNERABLE, select_crypto_components
from cbom_diff.parser import (
    ASSET_ALGORITHM,
    ASSET_CERTIFICATE,
    ASSET_PROTOCOL,
    ASSET_RELATED_MATERIAL,
    USAGE_IMPLEMENTED,
    USAGE_UNKNOWN,
    USAGE_USED,
    asymmetric_family,
    compact,
    curve_bits,
    format_tls_version,
    infer_primitive,
    is_hybrid,
    is_pqc,
    is_weak_cipher_suite,
    parse_bom,
    parse_datetime,
    parse_tls_version,
)


def one(doc):
    parsed = parse_bom(doc)
    assert len(parsed.assets) == 1
    return parsed.assets[0]


# --------------------------------------------------------------------------- #
# component selection
# --------------------------------------------------------------------------- #


def test_crypto_asset_type_alias_is_selected():
    doc = bom(alg("RSA", ctype="crypto-asset"), {"type": "library", "name": "x"})
    assert [c["name"] for c in select_crypto_components(doc)] == ["RSA"]


def test_both_type_spellings_are_combined():
    doc = bom(alg("RSA", ctype="crypto-asset"), alg("AES-256", ctype="cryptographic-asset"))
    assert len(parse_bom(doc).assets) == 2


def test_all_four_asset_types_are_recognised():
    doc = bom(alg("AES-256", "ae", ref="a"), cert("c"), proto("p", "1.3"), rcm("k"))
    types = sorted(a.asset_type for a in parse_bom(doc).assets)
    assert types == sorted([ASSET_ALGORITHM, ASSET_CERTIFICATE, ASSET_PROTOCOL, ASSET_RELATED_MATERIAL])


def test_unknown_asset_type_warns():
    comp = alg("AES-256", "ae")
    comp["cryptoProperties"]["assetType"] = "quantum-widget"
    parsed = parse_bom(bom(comp))
    assert parsed.assets[0].asset_type == ASSET_ALGORITHM
    assert any("unknown assetType" in w for w in parsed.warnings)


# --------------------------------------------------------------------------- #
# algorithms
# --------------------------------------------------------------------------- #


def test_variant_used_when_name_is_opaque():
    asset = one(bom(alg("customer-cipher-v2", "block-cipher", variant="AES-256-GCM")))
    assert asset.categories == frozenset({SAFE})


def test_algorithm_family_with_parameter_set():
    asset = one(bom(alg("internal-kem", "kem", algorithmFamily="ML-KEM", parameterSetIdentifier="1024")))
    assert asset.subject == "ML-KEM-1024"
    assert asset.categories == frozenset({SAFE})


def test_nist_quantum_level_zero_marks_unknown_asymmetric_as_vulnerable():
    asset = one(bom(alg("vendor-sig", "signature", nistQuantumSecurityLevel=0)))
    assert asset.categories == frozenset({VULNERABLE})
    assert asset.nist_quantum_level == 0


def test_nist_quantum_level_zero_ignored_for_symmetric():
    asset = one(bom(alg("vendor-cipher", "block-cipher", nistQuantumSecurityLevel=0)))
    assert asset.categories == frozenset()


@pytest.mark.parametrize("key", ["ellipticCurve", "curve"])
def test_curve_from_16_and_17_fields(key):
    asset = one(bom(alg("ECDSA", "signature", **{key: "secp384r1"})))
    assert asset.curve == "secp384r1"
    assert asset.curve_size == 384


@pytest.mark.parametrize(
    "text, bits",
    [("secp256r1", 256), ("P-384", 384), ("prime256v1", 256), ("brainpoolP320r1", 320),
     ("X25519", 255), ("Ed448", 448), ("secp224r1", 224), ("nistp521", 521), ("ECDSA-P256", 256),
     ("SecP256r1MLKEM768", 256), ("RSA-2048", None), (None, None)],
)
def test_curve_bits(text, bits):
    assert curve_bits(text) == bits


@pytest.mark.parametrize(
    "name, param, size",
    [("RSA", "3072", 3072), ("RSA-2048", None, 2048), ("FFDHE2048", None, 2048),
     ("DH", "4096", 4096), ("RSA-OAEP", None, None)],
)
def test_key_size_extraction(name, param, size):
    props = {"parameterSetIdentifier": param} if param else {}
    assert one(bom(alg(name, **props))).key_size == size


def test_key_size_backfilled_from_related_material():
    doc = bom(alg("RSA-OAEP", "pke", ref="a"), rcm("k", size=1024, alg_ref="a"))
    parsed = parse_bom(doc)
    assert parsed.by_ref["a"].key_size == 1024


@pytest.mark.parametrize(
    "name, props, mode",
    [("AES-256-ECB", {}, "ecb"), ("AES-256", {"mode": "ecb"}, "ecb"), ("AES_128_CBC", {}, "cbc"),
     ("AES-256-GCM", {}, "gcm"), ("AES-256", {"mode": "unknown"}, None), ("ChaCha20", {}, None)],
)
def test_mode_detection(name, props, mode):
    assert one(bom(alg(name, **props))).mode == mode


def test_ecb_on_aes256_keeps_safe_category():
    # the category is about the primitive; the mode is reported separately
    asset = one(bom(alg("AES-256-ECB", "block-cipher")))
    assert asset.categories == frozenset({SAFE})
    assert asset.mode == "ecb"


@pytest.mark.parametrize(
    "name, props, padding",
    [("RSA-PKCS1-1.5", {}, "pkcs1v15"), ("RSAES-PKCS1-v1_5", {}, "pkcs1v15"),
     ("RSA", {"padding": "pkcs1v15"}, "pkcs1v15"), ("RSA-OAEP", {}, "oaep"),
     ("RSASSA-PSS", {}, "pss"), ("RSA", {}, None)],
)
def test_padding_detection(name, props, padding):
    assert one(bom(alg(name, **props))).padding == padding


def test_cbc_without_mac_detected():
    asset = one(bom(alg("AES-256-CBC", "block-cipher", location="src/a.py")))
    assert asset.cbc_without_mac is True


def test_cbc_with_mac_in_same_file_is_fine():
    doc = bom(alg("AES-256-CBC", "block-cipher", location="src/a.py"),
              alg("HMAC-SHA256", "mac", location="src/a.py"))
    cbc = [a for a in parse_bom(doc).assets if a.mode == "cbc"][0]
    assert cbc.cbc_without_mac is False


def test_cbc_with_mac_in_other_file_is_flagged():
    doc = bom(alg("AES-256-CBC", "block-cipher", location="src/a.py"),
              alg("HMAC-SHA256", "mac", location="src/b.py"))
    cbc = [a for a in parse_bom(doc).assets if a.mode == "cbc"][0]
    assert cbc.cbc_without_mac is True


def test_cbc_with_hmac_in_name_is_fine():
    asset = one(bom(alg("AES-256-CBC-HMAC-SHA256", "ae")))
    assert asset.cbc_without_mac is False


@pytest.mark.parametrize(
    "subject, declared, expected",
    [("X25519MLKEM768", None, "kem"), ("ML-DSA-65", None, "signature"), ("ECDH", None, "key-agree"),
     ("SHA256withRSA", None, "signature"), ("RSA-OAEP", None, "pke"), ("HMAC-SHA256", None, "mac"),
     ("ChaCha20-Poly1305", None, "ae"), ("AES-256-CBC", None, "block-cipher"), ("SHA-384", None, "hash"),
     ("RSA", "signature", "signature"), ("Frobnicate", None, "unknown")],
)
def test_infer_primitive(subject, declared, expected):
    assert infer_primitive(subject, declared) == expected


@pytest.mark.parametrize(
    "subject, family",
    [("RSA-2048", "RSA"), ("ECDSA-P256", "ECC"), ("X25519", "ECC"), ("DH-3072", "DH"),
     ("FFDHE2048", "DH"), ("DSA", "DSA"), ("ML-DSA-65", None), ("AES-256", None)],
)
def test_asymmetric_family(subject, family):
    assert asymmetric_family(subject) == family


@pytest.mark.parametrize(
    "subject, pqc, hybrid",
    [("X25519MLKEM768", True, True), ("SecP384r1MLKEM1024", True, True), ("ML-KEM-768", True, False),
     ("XMSS-SHA2_10_256", True, False), ("LMS-SHA256-M32-H10", True, False), ("X25519", False, False)],
)
def test_pqc_and_hybrid_detection(subject, pqc, hybrid):
    assert is_pqc(subject) is pqc
    assert is_hybrid(subject) is hybrid


# --------------------------------------------------------------------------- #
# certificates
# --------------------------------------------------------------------------- #


def test_certificate_resolves_signature_and_key():
    doc = bom(
        alg("SHA256withRSA", "signature", ref="sig"),
        alg("RSA", "pke", ref="rsa"),
        rcm("key", size=3072, alg_ref="rsa"),
        cert("c", sig="sig", key="key", not_after="2030-01-01T00:00:00Z"),
    )
    c = parse_bom(doc).by_ref["c"]
    assert c.signature_algorithm == "SHA256WITHRSA"
    assert c.public_key_algorithm == "RSA"
    assert c.key_size == 3072
    assert c.categories == frozenset({VULNERABLE})
    assert c.not_valid_after == datetime(2030, 1, 1, tzinfo=timezone.utc)


def test_certificate_with_broken_signature_is_broken():
    doc = bom(alg("SHA1withRSA", "signature", ref="sig"), cert("c", sig="sig"))
    assert BROKEN in parse_bom(doc).by_ref["c"].categories


def test_certificate_with_pqc_key_is_safe():
    doc = bom(alg("ML-DSA-87", "signature", ref="sig"), rcm("k", alg_ref="sig"),
              cert("c", sig="sig", key="k"))
    assert parse_bom(doc).by_ref["c"].categories == frozenset({SAFE})


def test_compromised_key_does_not_mark_certificate_algorithm_broken():
    doc = bom(alg("ECDSA", "signature", ref="sig"), rcm("k", state="compromised", alg_ref="sig"),
              cert("c", sig="sig", key="k"))
    parsed = parse_bom(doc)
    assert parsed.by_ref["c"].categories == frozenset({VULNERABLE})
    assert BROKEN in parsed.by_ref["k"].categories


def test_certificate_invalid_date_warns():
    parsed = parse_bom(bom(cert("c", not_after="not-a-date")))
    assert parsed.assets[0].not_valid_after is None
    assert any("invalid date" in w for w in parsed.warnings)


def test_unresolved_reference_warns():
    parsed = parse_bom(bom(cert("c", sig="missing-alg")))
    assert any("unresolved reference 'missing-alg'" in w for w in parsed.warnings)


@pytest.mark.parametrize(
    "value, expected",
    [("2025-01-01", datetime(2025, 1, 1, tzinfo=timezone.utc)),
     ("2025-01-01T12:00:00Z", datetime(2025, 1, 1, 12, tzinfo=timezone.utc)),
     ("2025-01-01T14:00:00+02:00", datetime(2025, 1, 1, 12, tzinfo=timezone.utc)),
     ("2025-01-01T12:00:00.1234567Z", datetime(2025, 1, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)),
     ("2025-01-01T12:00:00.5+00:00", datetime(2025, 1, 1, 12, 0, 0, 500000, tzinfo=timezone.utc)),
     (None, None), ("", None)],
)
def test_parse_datetime(value, expected):
    assert parse_datetime(value) == expected


def test_parse_datetime_garbage_raises():
    with pytest.raises(ValueError):
        parse_datetime("yesterday")


# --------------------------------------------------------------------------- #
# protocols
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "ptype, version, name, expected",
    [("tls", "1.2", None, (1, 2)), ("tls", "TLSv1.3", None, (1, 3)), ("tls", None, "TLSv1.0", (1, 0)),
     ("tls", "SSLv3", None, (0, 3)), ("ssl", "3.0", None, (0, 3)), ("dtls", "1.0", None, (1, 1)),
     ("dtls", "1.2", None, (1, 2)), ("tls", None, "TLS", None), ("tls", "TLSv12", None, (1, 2))],
)
def test_parse_tls_version(ptype, version, name, expected):
    assert parse_tls_version(ptype, version, name) == expected


def test_format_tls_version():
    assert format_tls_version((0, 3)) == "SSLv3"
    assert format_tls_version((1, 3)) == "TLS 1.3"
    assert format_tls_version(None) == "unknown"


def test_protocol_groups_from_protocol_and_cipher_suites():
    asset = one(bom(proto("p", "1.3", groups=["x25519"], suite_groups=["X25519MLKEM768"])))
    assert asset.tls_groups == ["x25519", "X25519MLKEM768"]
    assert asset.has_pqc_group
    assert asset.categories == frozenset({SAFE})


def test_tls_without_pqc_group_is_vulnerable():
    asset = one(bom(proto("p", "1.3", groups=["x25519", "secp256r1"])))
    assert asset.categories == frozenset({VULNERABLE})


@pytest.mark.parametrize("version", ["1.0", "1.1", "SSLv3"])
def test_old_tls_is_broken(version):
    asset = one(bom(proto("p", version)))
    assert BROKEN in asset.categories


def test_tls_group_objects_and_suite_refs():
    comp = proto("p", "1.3", suites=[{"name": "TLS_AES_256_GCM_SHA384", "algorithms": ["aes"]}],
                 groups=[{"name": "MLKEM1024"}])
    doc = bom(alg("AES-256-GCM", "ae", ref="aes"), comp)
    parsed = parse_bom(doc)
    p = parsed.by_ref["p"]
    assert p.tls_groups == ["MLKEM1024"]
    assert p.cipher_suites == ["TLS_AES_256_GCM_SHA384"]
    assert parsed.by_ref["aes"].usage == USAGE_USED


def test_non_tls_protocol_is_unclassified():
    asset = one(bom(proto("p", "2", ptype="ssh", name="SSH")))
    assert asset.tls_version is None
    assert asset.categories == frozenset()


@pytest.mark.parametrize(
    "suite, weak",
    [("TLS_RSA_WITH_RC4_128_SHA", True), ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", True),
     ("TLS_RSA_WITH_DES_CBC_SHA", True), ("TLS_RSA_WITH_NULL_SHA256", True),
     ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", True), ("TLS_DH_anon_WITH_AES_128_CBC_SHA", True),
     ("TLS_AES_256_GCM_SHA384", False), ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", False)],
)
def test_weak_cipher_suites(suite, weak):
    assert is_weak_cipher_suite(suite) is weak


# --------------------------------------------------------------------------- #
# related crypto material
# --------------------------------------------------------------------------- #


def test_related_material_fields():
    asset = one(bom(rcm("k", "secret-key", size=256, state="Deactivated", expirationDate="2026-01-01",
                        value="abc")))
    assert asset.material_type == "secret-key"
    assert asset.state == "deactivated"
    assert asset.size == 256
    assert asset.has_value
    assert asset.expiration == datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_related_material_inherits_algorithm_category():
    doc = bom(alg("RSA", "pke", ref="rsa"), rcm("k", alg_ref="rsa"))
    assert parse_bom(doc).by_ref["k"].categories == frozenset({VULNERABLE})


def test_compromised_material_is_broken():
    doc = bom(alg("ML-KEM-768", "kem", ref="kem"), rcm("k", state="compromised", alg_ref="kem"))
    assert parse_bom(doc).by_ref["k"].categories == frozenset({BROKEN})


# --------------------------------------------------------------------------- #
# dependency graph
# --------------------------------------------------------------------------- #


def test_dependency_usage_classification():
    doc = bom(
        alg("RSA", ref="rsa"), alg("MD5", ref="md5"), alg("AES-256", ref="aes"), alg("SHA-1", ref="sha1"),
        dependencies=[
            {"ref": "app", "dependsOn": ["lib", "rsa"]},
            {"ref": "lib", "provides": ["md5", "rsa"]},
            {"ref": "other-lib", "provides": ["md5"]},
        ],
    )
    parsed = parse_bom(doc)
    assert parsed.has_dependencies
    assert parsed.by_ref["rsa"].usage == USAGE_USED
    assert parsed.by_ref["rsa"].provided_by == ["lib"]
    assert parsed.by_ref["md5"].usage == USAGE_IMPLEMENTED
    assert parsed.by_ref["md5"].provided_by == ["lib", "other-lib"]
    assert parsed.by_ref["aes"].usage == USAGE_UNKNOWN
    assert parsed.by_ref["sha1"].usage == USAGE_UNKNOWN


def test_reference_from_certificate_counts_as_use():
    doc = bom(alg("SHA1withRSA", ref="sig"), cert("c", sig="sig"),
              dependencies=[{"ref": "lib", "provides": ["sig"]}])
    assert parse_bom(doc).by_ref["sig"].usage == USAGE_USED


def test_malformed_dependencies_are_ignored():
    doc = bom(alg("RSA", ref="rsa"), dependencies=["junk", {"dependsOn": ["rsa"]}, {"ref": "a", "dependsOn": "rsa"}])
    assert parse_bom(doc).by_ref["rsa"].usage == USAGE_UNKNOWN


def test_duplicate_bom_ref_warns():
    parsed = parse_bom(bom(alg("RSA", ref="x", location="a"), alg("AES-256", ref="x", location="b")))
    assert any("duplicate bom-ref" in w for w in parsed.warnings)


def test_occurrences_keep_lines_sorted():
    comp = alg("RSA")
    comp["evidence"] = {"occurrences": [{"location": "b.py", "line": 3}, {"location": "a.py", "line": "9"},
                                        {"location": "a.py", "line": 9}]}
    asset = one(bom(comp))
    assert [(o.location, o.line) for o in asset.occurrences] == [("a.py", 9), ("b.py", 3)]


def test_compact():
    assert compact("ml_kem-1024") == "MLKEM1024"
    assert compact("TLS 1.2") == "TLS12"


def test_asset_to_dict_contains_type_specific_fields():
    data = one(bom(proto("p", "1.3", groups=["X25519MLKEM768"]))).to_dict()
    assert data["asset_type"] == "protocol"
    assert data["tls_groups"] == ["X25519MLKEM768"]
    assert data["protocol_version"] == "1.3"
