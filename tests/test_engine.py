import json
from pathlib import Path

import pytest

from cbom_diff.engine import (
    BROKEN,
    SAFE,
    UNCLASSIFIED,
    VULNERABLE,
    CBOMError,
    asset_from_component,
    classify,
    diff_boms,
    diff_files,
    extract_assets,
    load_cbom,
    normalize_algorithm_name,
    primary_category,
    select_crypto_components,
    spec_version_warning,
)

FIXTURES = Path(__file__).parent / "fixtures"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def algo(name, primitive="unknown", location=None, bom_ref=None, param=None, typed=True):
    comp = {"name": name, "cryptoProperties": {"assetType": "algorithm",
                                               "algorithmProperties": {"primitive": primitive}}}
    if typed:
        comp["type"] = "cryptographic-asset"
    if param is not None:
        comp["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] = param
    if bom_ref is not None:
        comp["bom-ref"] = bom_ref
    if location is not None:
        comp["evidence"] = {"occurrences": [{"location": location}]}
    return comp


def bom(*components, spec="1.6"):
    doc = {"bomFormat": "CycloneDX", "components": list(components)}
    if spec is not None:
        doc["specVersion"] = spec
    return doc


def write_json(tmp_path, name, data):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- #
# normalisation
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("aes-256-gcm", "AES-256-GCM"),
        ("  aes_256 gcm ", "AES-256-GCM"),
        ("SHA--256", "SHA-256"),
        ("-ml-kem-768-", "ML-KEM-768"),
        ("Ed25519", "ED25519"),
    ],
)
def test_normalize_algorithm_name(raw, expected):
    assert normalize_algorithm_name(raw) == expected


# --------------------------------------------------------------------------- #
# classification
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "name",
    [
        "RSA", "RSA-2048", "RSA-4096", "RSASSA-PSS", "RSA-OAEP", "SHA256withRSA",
        "ECDSA", "ECDSA-P256", "SHA384withECDSA",
        "ECDH", "ECDHE", "ECDH-ES",
        "DSA", "DSA-2048", "SHA256withDSA",
        "DH", "DH-2048", "DHE", "FFDH", "Diffie-Hellman",
        "Ed25519", "X25519", "EdDSA", "Ed448", "X448",
    ],
)
def test_classical_public_key_is_quantum_vulnerable_only(name):
    assert classify(name) == frozenset({VULNERABLE})


@pytest.mark.parametrize(
    "name",
    ["MD5", "HMAC-MD5", "SHA-1", "SHA1", "HMAC-SHA1", "3DES", "TripleDES", "DESede",
     "DES-EDE3-CBC", "TDEA", "RC4", "ARCFOUR", "RSA-1024", "RSA1024", "RSA-512"],
)
def test_legacy_is_broken_and_vulnerable(name):
    assert classify(name) == frozenset({BROKEN, VULNERABLE})


@pytest.mark.parametrize("name", ["DES", "DES-CBC", "des"])
def test_single_des_is_broken_only(name):
    assert classify(name) == frozenset({BROKEN})


def test_rsa_key_size_from_parameter_set():
    assert classify("RSA", "1024") == frozenset({BROKEN, VULNERABLE})
    assert classify("RSA", "2048") == frozenset({VULNERABLE})
    assert classify("RSA-1024", "1024") == frozenset({BROKEN, VULNERABLE})


@pytest.mark.parametrize(
    "name",
    [
        "ML-KEM", "ML-KEM-768", "MLKEM1024", "Kyber768", "CRYSTALS-Kyber",
        "ML-DSA-65", "MLDSA87", "Dilithium3", "CRYSTALS-Dilithium",
        "SLH-DSA-SHA2-128s", "SPHINCS+", "SPHINCS+-SHAKE-256f",
        "HQC-128", "Classic-McEliece-348864",
        "AES-256", "AES256", "AES-256-GCM", "aes_256_cbc",
        "ChaCha20", "ChaCha20-Poly1305",
        "SHA-256", "SHA256", "SHA-384", "SHA-512", "SHA2-256", "SHA-512/256", "HMAC-SHA256",
        "SHA3", "SHA3-256", "SHA-3", "SHAKE256",
        "BLAKE2b", "BLAKE2s-256", "BLAKE3",
    ],
)
def test_pqc_and_strong_symmetric_are_safe(name):
    assert classify(name) == frozenset({SAFE})


def test_aes_256_via_parameter_set():
    assert classify("AES", "256") == frozenset({SAFE})


@pytest.mark.parametrize(
    "name",
    ["X25519MLKEM768", "X25519Kyber768Draft00", "X25519-ML-KEM-768",
     "Ed25519-ML-DSA-65", "Ed448-Dilithium5"],
)
def test_curve25519_pqc_hybrid_is_safe(name):
    assert classify(name) == frozenset({SAFE})


@pytest.mark.parametrize("name", ["ECDH-P256+ML-KEM-768", "RSA-3072+ML-DSA-65"])
def test_non_curve25519_hybrids_stay_vulnerable(name):
    # strict mode: only X25519/Ed25519-style hybrids are exempted
    assert classify(name) == frozenset({VULNERABLE})


@pytest.mark.parametrize("name", ["ML-DSA-44", "SLH-DSA", "ECDSA", "EdDSA"])
def test_dsa_pattern_does_not_misfire(name):
    # ML-DSA/SLH-DSA must not be confused with classic DSA
    cats = classify(name)
    if name.startswith(("ML", "SLH")):
        assert cats == frozenset({SAFE})
    else:
        assert cats == frozenset({VULNERABLE})


@pytest.mark.parametrize("name", ["AES-128-GCM", "HMAC", "TLS", "x509-cert", "SHA-224", "Camellia"])
def test_unknown_algorithms_are_unclassified(name):
    assert classify(name) == frozenset()


def test_safe_never_combined_with_vulnerable():
    # contains SHA-256 (safe) and RSA (vulnerable) -> vulnerable only
    assert classify("SHA256withRSA") == frozenset({VULNERABLE})
    assert classify("PBKDF2-HMAC-SHA1") == frozenset({BROKEN, VULNERABLE})


def test_primary_category():
    assert primary_category({BROKEN, VULNERABLE}) == BROKEN
    assert primary_category({VULNERABLE}) == VULNERABLE
    assert primary_category({SAFE}) == SAFE
    assert primary_category(set()) == UNCLASSIFIED


# --------------------------------------------------------------------------- #
# loading
# --------------------------------------------------------------------------- #


def test_load_cbom_ok():
    data = load_cbom(FIXTURES / "baseline.json")
    assert data["specVersion"] == "1.6"


def test_load_cbom_missing_file(tmp_path):
    with pytest.raises(CBOMError, match="file not found"):
        load_cbom(tmp_path / "nope.json")


def test_load_cbom_directory(tmp_path):
    with pytest.raises(CBOMError):
        load_cbom(tmp_path)


def test_load_cbom_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(CBOMError, match="invalid JSON"):
        load_cbom(p)


def test_load_cbom_not_utf8(tmp_path):
    p = tmp_path / "bin.json"
    p.write_bytes(b"\xff\xfe\x00garbage")
    with pytest.raises(CBOMError):
        load_cbom(p)


@pytest.mark.parametrize(
    "payload, message",
    [
        ([], "must be an object"),
        ({"bomFormat": "SPDX"}, "bomFormat"),
        ({"bomFormat": "CycloneDX", "components": {}}, "components"),
    ],
)
def test_load_cbom_structural_errors(tmp_path, payload, message):
    p = write_json(tmp_path, "x.json", payload)
    with pytest.raises(CBOMError, match=message):
        load_cbom(p)


@pytest.mark.parametrize(
    "spec, expect_warning",
    [("1.6", False), ("1.7", False), ("2.0", False), ("1.5", True), (None, True), ("x", True)],
)
def test_spec_version_warning(spec, expect_warning):
    assert (spec_version_warning(bom(spec=spec)) is not None) is expect_warning


# --------------------------------------------------------------------------- #
# extraction & fingerprints
# --------------------------------------------------------------------------- #


def test_select_prefers_typed_crypto_assets():
    doc = bom(
        algo("RSA", typed=True),
        algo("MD5", typed=False),  # has cryptoProperties but wrong type
        {"type": "library", "name": "openssl"},
    )
    names = [c["name"] for c in select_crypto_components(doc)]
    assert names == ["RSA"]


def test_select_falls_back_to_crypto_properties():
    doc = bom(algo("RSA", typed=False), algo("MD5", typed=False), {"type": "library", "name": "x"})
    names = [c["name"] for c in select_crypto_components(doc)]
    assert names == ["RSA", "MD5"]


def test_select_includes_nested_components():
    parent = {"type": "library", "name": "openssl", "components": [algo("ML-KEM-768")]}
    assert [c["name"] for c in select_crypto_components(bom(parent))] == ["ML-KEM-768"]


def test_select_tolerates_garbage_entries():
    doc = bom("string", 42, None, algo("AES-256"))
    assert len(select_crypto_components(doc)) == 1
    assert select_crypto_components({"bomFormat": "CycloneDX"}) == []


def test_fingerprint_uses_location_first():
    a = asset_from_component(algo("aes_256_gcm", "ae", location="src/a.py", bom_ref="ref-1"))
    assert a.fingerprint == ("AES-256-GCM", "ae", "src/a.py")
    assert a.category == SAFE


def test_fingerprint_falls_back_to_bom_ref():
    a = asset_from_component(algo("RSA", "pke", bom_ref="ref-1"))
    assert a.fingerprint == ("RSA", "pke", "ref-1")


def test_fingerprint_without_location_or_ref():
    a = asset_from_component(algo("RSA"))
    assert a.fingerprint == ("RSA", "unknown", "")


def test_fingerprint_multiple_locations_sorted_and_deduplicated():
    comp = algo("MD5", "hash")
    comp["evidence"] = {"occurrences": [{"location": "b.py"}, {"location": "a.py"},
                                        {"location": "b.py"}, {"line": 3}]}
    assert asset_from_component(comp).location == "a.py;b.py"


def test_fingerprint_is_stable_against_bom_ref_changes():
    a = asset_from_component(algo("RSA", "pke", location="x.py", bom_ref="uuid-1"))
    b = asset_from_component(algo("RSA", "pke", location="x.py", bom_ref="uuid-2"))
    assert a.fingerprint == b.fingerprint


def test_primitive_fallback_to_asset_type_and_name_fallback_to_oid():
    comp = {"type": "cryptographic-asset",
            "cryptoProperties": {"assetType": "certificate", "oid": "1.2.3"}}
    a = asset_from_component(comp)
    assert a.name == "1.2.3"
    assert a.primitive == "certificate"


def test_extract_assets_deduplicates():
    doc = bom(algo("RSA", "pke", location="a.py"), algo("rsa", "PKE", location="a.py"))
    assert len(extract_assets(doc)) == 1


def test_asset_to_dict():
    d = asset_from_component(algo("MD5", "hash", location="a.py")).to_dict()
    assert d["category"] == BROKEN
    assert d["categories"] == sorted([BROKEN, VULNERABLE])
    assert d["location"] == "a.py"


# --------------------------------------------------------------------------- #
# diff
# --------------------------------------------------------------------------- #


def test_diff_fixture_files():
    result = diff_files(FIXTURES / "baseline.json", FIXTURES / "current.json")
    assert [a.name for a in result.added_vulnerable] == ["ECDSA"]
    assert result.added_broken == []
    assert [a.name for a in result.added_safe] == ["ML-KEM-768"]
    assert [a.name for a in result.removed_broken] == ["MD5"]
    assert [a.name for a in result.removed_vulnerable] == ["MD5"]
    assert result.unchanged_count == 2
    assert result.has_regression is True


def test_diff_identical_boms():
    doc = bom(algo("RSA", location="a"), algo("AES-256", location="b"))
    result = diff_boms(doc, doc)
    assert result.unchanged_count == 2
    assert result.has_regression is False
    assert all(v == 0 for k, v in result.summary().items()
               if k.startswith(("added", "removed")))


def test_diff_added_broken_counts_in_both_lists():
    result = diff_boms(bom(), bom(algo("MD5", "hash", location="x")))
    assert len(result.added_broken) == 1
    assert len(result.added_vulnerable) == 1
    assert result.added_safe == []


def test_diff_single_des_is_broken_not_vulnerable():
    result = diff_boms(bom(), bom(algo("DES", "block-cipher", location="x")))
    assert len(result.added_broken) == 1
    assert result.added_vulnerable == []


def test_diff_migration_to_pqc():
    base = bom(algo("RSA-2048", "pke", location="kex.py"), algo("SHA-1", "hash", location="h.py"))
    cur = bom(algo("ML-KEM-768", "kem", location="kex.py"), algo("SHA-256", "hash", location="h.py"))
    r = diff_boms(base, cur)
    assert {a.name for a in r.removed_vulnerable} == {"RSA-2048", "SHA-1"}
    assert {a.name for a in r.removed_broken} == {"SHA-1"}
    assert {a.name for a in r.added_safe} == {"ML-KEM-768", "SHA-256"}
    assert r.added_vulnerable == r.added_broken == []
    assert r.unchanged_count == 0
    assert r.has_regression is False


def test_diff_location_change_is_add_plus_remove():
    r = diff_boms(bom(algo("RSA", location="a.py")), bom(algo("RSA", location="b.py")))
    assert len(r.added_vulnerable) == 1
    assert len(r.removed_vulnerable) == 1
    assert r.unchanged_count == 0


def test_diff_unclassified_and_removed_safe():
    r = diff_boms(bom(algo("ML-KEM", location="k")), bom(algo("Camellia", location="c")))
    assert [a.name for a in r.added_unclassified] == ["CAMELLIA"]
    assert [a.name for a in r.removed_safe] == ["ML-KEM"]


def test_diff_results_are_sorted_and_serializable():
    cur = bom(algo("RSA", location="z"), algo("ECDSA", location="a"), algo("DH", location="m"))
    r = diff_boms(bom(), cur)
    assert [a.name for a in r.added_vulnerable] == ["DH", "ECDSA", "RSA"]
    data = json.loads(json.dumps(r.to_dict()))
    assert data["summary"]["added_vulnerable"] == 3
    assert data["unchanged_count"] == 0
    for key in ("added_broken", "added_vulnerable", "added_safe",
                "removed_vulnerable", "removed_broken"):
        assert key in data
