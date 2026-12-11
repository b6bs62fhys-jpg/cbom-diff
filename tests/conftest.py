"""Builders for synthetic CycloneDX 1.6 CBOMs used across the test suite."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
REF_TIME = datetime(2026, 12, 11, tzinfo=timezone.utc)


def _occ(location, line=None):
    if location is None:
        return {}
    occ = {"location": location}
    if line is not None:
        occ["line"] = line
    return {"evidence": {"occurrences": [occ]}}


def alg(name, primitive=None, ref=None, location=None, line=None, ctype="cryptographic-asset", **props):
    algo = dict(props)
    if primitive is not None:
        algo["primitive"] = primitive
    comp = {"type": ctype, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algo}}
    if ref:
        comp["bom-ref"] = ref
    comp.update(_occ(location, line))
    return comp


def cert(ref, name="cert", subject="CN=test", sig=None, key=None, not_before=None,
         not_after=None, location=None, props_key="certificateProperties"):
    props = {"subjectName": subject, "issuerName": "CN=Test CA"}
    if sig:
        props["signatureAlgorithmRef"] = sig
    if key:
        props["subjectPublicKeyRef"] = key
    if not_before:
        props["notValidBefore"] = not_before
    if not_after:
        props["notValidAfter"] = not_after
    comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "certificate", props_key: props}}
    comp.update(_occ(location))
    return comp


def proto(ref, version=None, suites=(), groups=None, ptype="tls", name="TLS", location=None,
          suite_groups=None):
    props = {"type": ptype}
    if version is not None:
        props["version"] = version
    cipher_suites = []
    for suite in suites:
        entry = {"name": suite} if isinstance(suite, str) else suite
        cipher_suites.append(entry)
    if suite_groups:
        cipher_suites.append({"name": "TLS_AES_256_GCM_SHA384", "tlsGroups": list(suite_groups)})
    if cipher_suites:
        props["cipherSuites"] = cipher_suites
    if groups is not None:
        props["tlsGroups"] = list(groups)
    comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": props}}
    comp.update(_occ(location or f"conf/{ref}.conf"))
    return comp


def rcm(ref, mtype="private-key", size=None, state=None, alg_ref=None, name=None,
        location=None, **extra):
    props = {"type": mtype}
    if size is not None:
        props["size"] = size
    if state:
        props["state"] = state
    if alg_ref:
        props["algorithmRef"] = alg_ref
    props.update(extra)
    comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name or ref,
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": props}}
    comp.update(_occ(location))
    return comp


def bom(*components, dependencies=None, spec="1.6"):
    doc = {"bomFormat": "CycloneDX", "specVersion": spec, "components": list(components)}
    if dependencies is not None:
        doc["dependencies"] = dependencies
    return doc


@pytest.fixture
def ref_time():
    return REF_TIME


@pytest.fixture
def fixtures_dir():
    return FIXTURES
