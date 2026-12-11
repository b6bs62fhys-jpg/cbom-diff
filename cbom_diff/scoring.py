"""Quantum-readiness score, HNDL / Mosca risk and remediation advice.

The score is deterministic and independent of the selected policy profile:
it always uses the asset categories and the *default* profile's hygiene
findings, so scores stay comparable across teams and profiles.

Score
    ``round(100 * sum(w_i * r_i) / sum(w_i))`` over all crypto assets, where
    ``r_i`` is the readiness of the asset (1.0 safe ... 0.0 broken, reduced
    by hygiene findings) and ``w_i`` its HNDL weight (key agreement, KEM,
    PKE and TLS weigh 3x, signatures 1.5x, hashes 1x). Assets that a library
    only *implements* but nobody uses count with 25 % weight. An empty CBOM
    scores 100.

HNDL
    "Harvest now, decrypt later": confidentiality assets (key exchange, PKE,
    TLS, secret key material) protected by quantum-vulnerable algorithms are
    at risk *today* if Mosca's inequality ``X + Y > Z`` holds (X = data
    shelf life, Y = migration time, Z = years until a CRQC).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from .engine import BROKEN, SAFE, UNCLASSIFIED, VULNERABLE
from .parser import (
    ASSET_CERTIFICATE,
    ASSET_PROTOCOL,
    ASSET_RELATED_MATERIAL,
    HASH_PRIMITIVES,
    KEY_EXCHANGE_PRIMITIVES,
    SECRET_MATERIAL_TYPES,
    SIGNATURE_PRIMITIVES,
    SYMMETRIC_PRIMITIVES,
    USAGE_IMPLEMENTED,
    ParsedAsset,
    ParsedBOM,
    asymmetric_family,
)
from .policies import CATEGORY_RULES, SEVERITY_RANK, Finding

__all__ = [
    "HNDL_LEVELS",
    "MoscaParams",
    "ScoreResult",
    "aggregate_remediations",
    "asset_readiness",
    "compute_score",
    "hndl_level",
    "hndl_weight",
    "remediation_for",
]

CATEGORY_READINESS = {SAFE: 1.0, UNCLASSIFIED: 0.6, VULNERABLE: 0.25, BROKEN: 0.0}
SEVERITY_FACTOR = {"critical": 0.0, "high": 0.5, "medium": 0.85, "low": 0.95, "info": 1.0}
IMPLEMENTED_WEIGHT = 0.25
HNDL_LEVELS = ("none", "low", "medium", "high")


# --------------------------------------------------------------------------- #
# Mosca
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class MoscaParams:
    """Mosca's theorem: data is at risk if ``shelf_life + migration > crqc``."""

    shelf_life_years: float = 10.0
    migration_years: float = 5.0
    crqc_years: float = 12.0

    def __post_init__(self) -> None:
        for name in ("shelf_life_years", "migration_years", "crqc_years"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or value < 0 or math.isnan(value):
                raise ValueError(f"{name} must be a non-negative number")

    @property
    def at_risk(self) -> bool:
        return self.shelf_life_years + self.migration_years > self.crqc_years

    @property
    def margin_years(self) -> float:
        """Positive: safety margin; negative: years of exposure."""
        return self.crqc_years - (self.shelf_life_years + self.migration_years)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "shelf_life_years": self.shelf_life_years,
            "migration_years": self.migration_years,
            "crqc_years": self.crqc_years,
            "at_risk": self.at_risk,
            "margin_years": self.margin_years,
        }


# --------------------------------------------------------------------------- #
# Weights and readiness
# --------------------------------------------------------------------------- #


def _is_confidentiality(asset: ParsedAsset) -> bool:
    if asset.asset_type == ASSET_PROTOCOL:
        return True
    if asset.asset_type == ASSET_RELATED_MATERIAL:
        return asset.material_type in SECRET_MATERIAL_TYPES
    return asset.primitive in KEY_EXCHANGE_PRIMITIVES


def hndl_weight(asset: ParsedAsset) -> float:
    """Weight of an asset in the score; HNDL-critical assets weigh most."""
    if _is_confidentiality(asset):
        weight = 3.0 if asset.asset_type != ASSET_RELATED_MATERIAL else 2.0
    elif asset.asset_type == ASSET_CERTIFICATE or asset.primitive in SIGNATURE_PRIMITIVES:
        weight = 1.5
    elif asset.primitive in SYMMETRIC_PRIMITIVES:
        weight = 1.5
    else:
        weight = 1.0
    if asset.usage == USAGE_IMPLEMENTED:
        weight *= IMPLEMENTED_WEIGHT
    return weight


def asset_readiness(asset: ParsedAsset, findings: Iterable[Finding] = ()) -> float:
    """Readiness 0..1 of an asset: category base value times finding penalties."""
    value = CATEGORY_READINESS[asset.category]
    for finding in findings:
        if finding.rule_id not in CATEGORY_RULES:
            value *= SEVERITY_FACTOR[finding.severity]
    return value


def hndl_level(
    asset: ParsedAsset,
    mosca: Optional[MoscaParams] = None,
    reference_time: Optional[datetime] = None,
) -> str:
    """Return the HNDL risk of an asset: none, low, medium or high."""
    mosca = mosca or MoscaParams()
    category = asset.category
    if category == SAFE:
        level = "none"
    elif _is_confidentiality(asset):
        if category == BROKEN:
            level = "high"
        elif category == VULNERABLE:
            level = "high" if mosca.at_risk else "medium"
        else:
            level = "low"
    elif asset.primitive in SYMMETRIC_PRIMITIVES:
        level = "high" if category == BROKEN else "low"
    elif category in (VULNERABLE, BROKEN) and (
        asset.asset_type == ASSET_CERTIFICATE or asset.primitive in SIGNATURE_PRIMITIVES
    ):
        # forgery, not decryption: only long-lived certificates matter
        level = "low"
        now = reference_time or datetime.now(timezone.utc)
        horizon = now + timedelta(days=365.25 * mosca.crqc_years)
        if asset.not_valid_after and asset.not_valid_after > horizon:
            level = "medium"
    elif category == UNCLASSIFIED:
        level = "low" if asset.primitive not in HASH_PRIMITIVES else "none"
    else:
        level = "low"
    if asset.usage == USAGE_IMPLEMENTED and level != "none":
        level = HNDL_LEVELS[HNDL_LEVELS.index(level) - 1]
    return level


@dataclass
class ScoreResult:
    score: int
    asset_count: int
    total_weight: float
    by_category: Dict[str, int] = field(default_factory=dict)
    hndl: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "asset_count": self.asset_count,
            "total_weight": round(self.total_weight, 4),
            "by_category": dict(self.by_category),
            "hndl": dict(self.hndl),
        }


def compute_score(
    bom: ParsedBOM,
    hygiene_findings: Iterable[Finding] = (),
    mosca: Optional[MoscaParams] = None,
    reference_time: Optional[datetime] = None,
) -> ScoreResult:
    by_asset: Dict[int, List[Finding]] = {}
    for finding in hygiene_findings:
        by_asset.setdefault(id(finding.asset), []).append(finding)

    total_weight = 0.0
    achieved = 0.0
    by_category = {SAFE: 0, VULNERABLE: 0, BROKEN: 0, UNCLASSIFIED: 0}
    hndl = {level: 0 for level in HNDL_LEVELS}
    for asset in bom.assets:
        weight = hndl_weight(asset)
        total_weight += weight
        achieved += weight * asset_readiness(asset, by_asset.get(id(asset), ()))
        by_category[asset.category] += 1
        hndl[hndl_level(asset, mosca, reference_time)] += 1

    score = 100 if total_weight == 0 else int(round(100 * achieved / total_weight))
    return ScoreResult(score, len(bom.assets), total_weight, by_category, hndl)


# --------------------------------------------------------------------------- #
# Remediation
# --------------------------------------------------------------------------- #

_TARGETS = {
    "default": {
        "key-exchange": "X25519MLKEM768 (hybrid ML-KEM, FIPS 203)",
        "signature": "Ed25519 + ML-DSA-65 (hybrid/composite, FIPS 204) or SLH-DSA (FIPS 205)",
        "hash": "SHA-256 / SHA-384 or SHA3-256",
        "symmetric": "AES-256-GCM or ChaCha20-Poly1305",
        "mac": "HMAC-SHA-256",
        "tls": "TLS 1.3 with hybrid group X25519MLKEM768",
        "suite": "TLS 1.3 AEAD suites (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256)",
    },
    "bsi": {
        "key-exchange": "hybrid ECDH (brainpoolP384r1 / P-384) + ML-KEM-1024 (BSI TR-02102-1)",
        "signature": "hybrid ECDSA-P384 + ML-DSA-87, or SLH-DSA / XMSS / LMS (BSI TR-02102-1)",
        "hash": "SHA-256 / SHA-384 / SHA-512 or SHA3-256+",
        "symmetric": "AES-256-GCM",
        "mac": "HMAC-SHA-256",
        "tls": "TLS 1.3 (or TLS 1.2 per TR-02102-2) with a hybrid ML-KEM group",
        "suite": "TR-02102-2 suites (TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256)",
    },
    "cnsa": {
        "key-exchange": "ML-KEM-1024 (CNSA 2.0)",
        "signature": "ML-DSA-87 (CNSA 2.0); LMS / XMSS for firmware signing",
        "hash": "SHA-384 or SHA-512",
        "symmetric": "AES-256-GCM",
        "mac": "HMAC-SHA-384",
        "tls": "TLS 1.3 with ML-KEM-1024",
        "suite": "TLS_AES_256_GCM_SHA384",
    },
}

_ALGORITHM_RULES = {
    "CBOM-BROKEN-ALG",
    "CBOM-QV-ALG",
    "CBOM-HYBRID-REQUIRED",
    "CBOM-ALG-NOT-ALLOWED",
    "CBOM-ALG-FORBIDDEN",
    "CBOM-KEY-SIZE",
    "CBOM-KEY-SIZE-UNKNOWN",
}


def _kind(asset: ParsedAsset) -> str:
    if asset.asset_type == ASSET_CERTIFICATE:
        return "signature"
    primitive = asset.primitive
    if primitive in KEY_EXCHANGE_PRIMITIVES:
        return "key-exchange"
    if primitive in SIGNATURE_PRIMITIVES:
        return "signature"
    if primitive in HASH_PRIMITIVES:
        return "hash"
    if primitive == "mac":
        return "mac"
    if primitive in SYMMETRIC_PRIMITIVES:
        return "symmetric"
    if asymmetric_family(asset.subject):
        return "key-exchange"
    return "symmetric" if primitive in ("kdf", "drbg") else "other"


def remediation_for(finding: Finding, profile: str = "default") -> str:
    """Return a concrete remediation recommendation for a finding."""
    targets = _TARGETS.get(profile, _TARGETS["default"])
    asset = finding.asset
    rule = finding.rule_id
    if rule in _ALGORITHM_RULES:
        kind = _kind(asset)
        if kind == "other":
            return "Replace with an algorithm approved by the policy"
        target = targets[kind]
        if rule == "CBOM-KEY-SIZE" and asymmetric_family(asset.subject) == "RSA":
            return f"Use RSA >= 3072 bit as an interim measure, then migrate to {target}"
        if rule == "CBOM-KEY-SIZE-UNKNOWN":
            return f"Declare the key size in the CBOM (parameterSetIdentifier) or migrate to {target}"
        return f"Migrate {asset.raw_name} to {target}"
    if rule == "CBOM-PQC-NOT-HYBRID":
        return f"Combine {asset.raw_name} with a classical algorithm: {targets['key-exchange' if _kind(asset) == 'key-exchange' else 'signature']}"
    if rule == "CBOM-WEAK-MODE":
        return f"Use an authenticated mode instead of {(asset.mode or 'ECB').upper()}: {targets['symmetric']}"
    if rule == "CBOM-WEAK-PADDING":
        return "Use RSA-OAEP (encryption) or RSA-PSS (signatures) as an interim measure, then migrate to " + (
            targets["signature"] if asset.primitive in SIGNATURE_PRIMITIVES else targets["key-exchange"]
        )
    if rule == "CBOM-CBC-NO-MAC":
        return f"Use {targets['symmetric']} or encrypt-then-MAC with {targets['mac']}"
    if rule in ("CBOM-TLS-VERSION", "CBOM-TLS-NO-PQC-GROUP", "CBOM-TLS-GROUP-NOT-ALLOWED"):
        return f"Configure {targets['tls']}"
    if rule in ("CBOM-TLS-WEAK-SUITE", "CBOM-TLS-SUITE-NOT-ALLOWED"):
        return f"Restrict cipher suites to {targets['suite']}"
    if rule == "CBOM-SSH-VERSION":
        return "Disable SSH-1; use SSH-2 with mlkem768x25519-sha256 or sntrup761x25519-sha512 key exchange"
    if rule == "CBOM-CERT-EXPIRED":
        return "Renew the certificate and automate rotation (e.g. ACME)"
    if rule == "CBOM-CERT-NOT-YET-VALID":
        return "Check the certificate validity period and system clocks"
    if rule in ("CBOM-CERT-WEAK-SIG", "CBOM-CERT-QV"):
        return f"Re-issue the certificate with {targets['signature']}"
    if rule == "CBOM-KEY-COMPROMISED":
        return "Revoke and rotate the key immediately; re-protect affected data (NIST SP 800-57)"
    if rule == "CBOM-KEY-INACTIVE":
        return "Remove inactive key material from configurations and code paths"
    if rule == "CBOM-KEY-EXPIRED":
        return "Rotate the key; its cryptoperiod has ended (NIST SP 800-57)"
    if rule == "CBOM-KEY-WEAK-SIZE":
        return f"Regenerate the key with adequate size or migrate to {targets['key-exchange']}"
    if rule == "CBOM-HARDCODED-SECRET":
        return "Move the secret to a secrets manager or HSM and rotate it"
    return "Review against the policy"


def aggregate_remediations(findings: Iterable[Finding]) -> List[Dict[str, Any]]:
    """Group findings by recommendation, most severe first."""
    groups: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        entry = groups.setdefault(
            finding.remediation,
            {"recommendation": finding.remediation, "severity": finding.severity,
             "rule_ids": set(), "assets": set(), "count": 0},
        )
        entry["count"] += 1
        entry["rule_ids"].add(finding.rule_id)
        entry["assets"].add(finding.asset.name)
        if SEVERITY_RANK[finding.severity] > SEVERITY_RANK[entry["severity"]]:
            entry["severity"] = finding.severity
    result = []
    for entry in groups.values():
        entry["rule_ids"] = sorted(entry["rule_ids"])
        entry["assets"] = sorted(entry["assets"])
        result.append(entry)
    return sorted(result, key=lambda e: (-SEVERITY_RANK[e["severity"]], -e["count"], e["recommendation"]))
