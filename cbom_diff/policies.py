"""Multi-framework policy and compliance engine.

Every profile is a declarative *policy spec* (a plain dict that round-trips
through JSON). The built-in profiles are:

* ``default``: PQC-readiness classification plus crypto hygiene
  (ECB, PKCS#1 v1.5, TLS < 1.2, expired certificates, compromised keys, ...)
* ``bsi-tr-02102``: BSI TR-02102-1/-2 (RSA/DH/DSA >= 3000 bit, ECC >= 250 bit,
  no SHA-1, no ECB, CBC only with MAC, TLS >= 1.2, hybrid PQC key exchange
  and signatures)
* ``nist-cnsa-2.0``: NSA CNSA 2.0 allowlist (AES-256, SHA-384/512,
  ML-KEM-1024, ML-DSA-87, SLH-DSA, LMS, XMSS; TLS 1.3)
* ``custom``: any JSON file following the same schema (``--policy-file``)

The JSON files under ``examples/policies/`` are exactly the built-in specs.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .engine import BROKEN, SAFE, VULNERABLE, Fingerprint
from .parser import (
    ASSET_ALGORITHM,
    ASSET_CERTIFICATE,
    ASSET_PROTOCOL,
    ASSET_RELATED_MATERIAL,
    CREDENTIAL_MATERIAL_TYPES,
    KEY_EXCHANGE_PRIMITIVES,
    SECRET_MATERIAL_TYPES,
    SIGNATURE_PRIMITIVES,
    SYMMETRIC_PRIMITIVES,
    USAGE_IMPLEMENTED,
    ParsedAsset,
    ParsedBOM,
    asymmetric_family,
    compact,
    format_tls_version,
    is_hybrid,
    is_pqc,
    is_weak_cipher_suite,
    parse_tls_version,
)

__all__ = [
    "BUILTIN_POLICIES",
    "CATEGORY_RULES",
    "RULES",
    "SEVERITIES",
    "Finding",
    "Policy",
    "PolicyError",
    "Rule",
    "get_policy",
    "load_policy_file",
    "matches",
    "severity_at_least",
]

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

POLICY_SCHEMA = "cbom-diff/policy/v1"


class PolicyError(Exception):
    """Raised for unknown profiles and invalid policy files."""


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


def _downgrade(severity: str) -> str:
    return SEVERITIES[max(0, SEVERITY_RANK[severity] - 1)]


# --------------------------------------------------------------------------- #
# Rule catalogue
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    tags: Tuple[str, ...] = ()


def _rule(rule_id, title, description, severity, *tags) -> Tuple[str, Rule]:
    return rule_id, Rule(rule_id, title, description, severity, tuple(tags))


RULES: Dict[str, Rule] = dict(
    [
        _rule("CBOM-BROKEN-ALG", "Broken legacy algorithm",
              "The algorithm is cryptographically broken today (MD5, SHA-1, DES, 3DES, RC4, RSA <= 1024).",
              "critical", "security", "cryptography", "broken"),
        _rule("CBOM-QV-ALG", "Quantum-vulnerable algorithm",
              "The algorithm is broken by a cryptographically relevant quantum computer (Shor).",
              "medium", "security", "cryptography", "pqc"),
        _rule("CBOM-WEAK-MODE", "Insecure block cipher mode",
              "The block cipher mode leaks plaintext structure (e.g. ECB), independent of key size.",
              "high", "security", "cryptography"),
        _rule("CBOM-WEAK-PADDING", "Insecure padding scheme",
              "The padding scheme is vulnerable to padding-oracle attacks (e.g. RSA PKCS#1 v1.5).",
              "high", "security", "cryptography"),
        _rule("CBOM-CBC-NO-MAC", "CBC without message authentication",
              "CBC encryption without a MAC is malleable and exposed to padding-oracle attacks.",
              "high", "security", "cryptography"),
        _rule("CBOM-KEY-SIZE", "Key size below policy minimum",
              "The key or curve size is below the minimum required by the policy.",
              "high", "security", "cryptography", "compliance"),
        _rule("CBOM-KEY-SIZE-UNKNOWN", "Key size cannot be verified",
              "The CBOM does not declare a key size, so the policy minimum cannot be verified.",
              "low", "compliance"),
        _rule("CBOM-HYBRID-REQUIRED", "Hybrid PQC scheme required",
              "The policy requires a hybrid (classical + PQC) scheme, but only classical cryptography is used.",
              "high", "security", "pqc", "compliance"),
        _rule("CBOM-PQC-NOT-HYBRID", "PQC algorithm used without hybrid",
              "The policy requires PQC algorithms to be combined with a classical algorithm.",
              "medium", "pqc", "compliance"),
        _rule("CBOM-ALG-NOT-ALLOWED", "Algorithm not on the allowlist",
              "The algorithm is not on the policy allowlist.",
              "high", "compliance"),
        _rule("CBOM-ALG-FORBIDDEN", "Forbidden algorithm",
              "The algorithm matches a forbidden pattern of the policy.",
              "high", "compliance"),
        _rule("CBOM-TLS-VERSION", "Insecure TLS/SSL version",
              "The protocol version is below the policy minimum (SSLv3, TLS 1.0 and TLS 1.1 are broken).",
              "high", "security", "tls"),
        _rule("CBOM-TLS-NO-PQC-GROUP", "TLS without PQC key exchange group",
              "No hybrid/PQC key exchange group (e.g. X25519MLKEM768) is configured; recorded traffic can be decrypted later (HNDL).",
              "medium", "security", "tls", "pqc"),
        _rule("CBOM-TLS-WEAK-SUITE", "Weak TLS cipher suite",
              "The cipher suite uses broken primitives (RC4, DES/3DES, NULL, EXPORT, MD5, anonymous).",
              "high", "security", "tls"),
        _rule("CBOM-TLS-SUITE-NOT-ALLOWED", "TLS cipher suite not allowed",
              "The cipher suite is not on the policy allowlist.",
              "high", "tls", "compliance"),
        _rule("CBOM-TLS-GROUP-NOT-ALLOWED", "TLS group not allowed",
              "The key exchange group is not on the policy allowlist.",
              "high", "tls", "compliance"),
        _rule("CBOM-SSH-VERSION", "Insecure SSH protocol version",
              "SSH protocol version 1 is broken.",
              "high", "security"),
        _rule("CBOM-CERT-EXPIRED", "Expired certificate",
              "The certificate's notValidAfter date is in the past.",
              "high", "security", "certificate"),
        _rule("CBOM-CERT-NOT-YET-VALID", "Certificate not yet valid",
              "The certificate's notValidBefore date is in the future.",
              "medium", "certificate"),
        _rule("CBOM-CERT-WEAK-SIG", "Certificate with broken signature algorithm",
              "The certificate is signed or keyed with a broken algorithm (e.g. SHA-1, MD5, RSA-1024).",
              "critical", "security", "certificate"),
        _rule("CBOM-CERT-QV", "Quantum-vulnerable certificate",
              "The certificate's signature or public key algorithm is quantum-vulnerable.",
              "medium", "certificate", "pqc"),
        _rule("CBOM-KEY-COMPROMISED", "Compromised key material",
              "The key material is in NIST SP 800-57 state 'compromised'.",
              "critical", "security", "key-management"),
        _rule("CBOM-KEY-INACTIVE", "Inactive key material still referenced",
              "The key material is deactivated, suspended or destroyed but still part of the CBOM.",
              "medium", "key-management"),
        _rule("CBOM-KEY-EXPIRED", "Expired key material",
              "The key material's expirationDate (cryptoperiod) has passed.",
              "medium", "key-management"),
        _rule("CBOM-KEY-WEAK-SIZE", "Weak key material size",
              "The key material is too short (RSA/DH/DSA < 2048, ECC < 224, symmetric < 128 bit).",
              "high", "security", "key-management"),
        _rule("CBOM-HARDCODED-SECRET", "Secret value embedded in CBOM",
              "A password, token or secret carries a literal value; it is likely hard-coded.",
              "high", "security", "secrets"),
    ]
)

#: Rules that restate the asset category; scoring skips them to avoid
#: penalising the same weakness twice.
CATEGORY_RULES = frozenset(
    {
        "CBOM-BROKEN-ALG",
        "CBOM-QV-ALG",
        "CBOM-CERT-WEAK-SIG",
        "CBOM-CERT-QV",
        "CBOM-TLS-NO-PQC-GROUP",
        "CBOM-TLS-VERSION",
        "CBOM-KEY-COMPROMISED",
    }
)


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    asset: ParsedAsset
    status: str = "new"
    remediation: str = ""
    hndl: str = "none"

    @property
    def key(self) -> Tuple[str, Fingerprint]:
        return (self.rule_id, self.asset.fingerprint)

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.rule.title,
            "severity": self.severity,
            "status": self.status,
            "message": self.message,
            "asset": {
                "name": self.asset.name,
                "asset_type": self.asset.asset_type,
                "primitive": self.asset.primitive,
                "location": self.asset.location,
                "bom_ref": self.asset.bom_ref,
                "category": self.asset.category,
                "usage": self.asset.usage,
                "fingerprint": list(self.asset.fingerprint),
            },
            "hndl": self.hndl,
            "remediation": self.remediation,
        }


# --------------------------------------------------------------------------- #
# Policy specs
# --------------------------------------------------------------------------- #

#: Keys and defaults of a policy spec.
SPEC_DEFAULTS: Dict[str, Any] = {
    "schema": POLICY_SCHEMA,
    "name": "custom",
    "description": "",
    "references": [],
    "classification": True,
    "allowed": [],
    "forbidden": [],
    "min_key_sizes": {},
    "flag_unknown_key_size": False,
    "forbidden_modes": ["ECB"],
    "forbidden_paddings": ["PKCS1V15"],
    "cbc_requires_mac": False,
    "require_hybrid": [],
    "hybrid_exempt": [],
    "min_tls_version": "1.2",
    "tls_require_pqc_group": True,
    "tls_allowed_groups": [],
    "tls_allowed_cipher_suites": [],
    "ignore_implemented_only": False,
    "severity_overrides": {},
    "remediation_profile": "default",
}

HYBRID_GROUPS = {
    "key-exchange": KEY_EXCHANGE_PRIMITIVES,
    "signature": SIGNATURE_PRIMITIVES,
}

_DEFAULT_SPEC = {
    "schema": POLICY_SCHEMA,
    "name": "default",
    "description": "PQC readiness classification plus baseline crypto hygiene.",
    "references": [],
    "classification": True,
    "forbidden_modes": ["ECB"],
    "forbidden_paddings": ["PKCS1V15"],
    "min_tls_version": "1.2",
    "tls_require_pqc_group": True,
    "remediation_profile": "default",
}

_BSI_SPEC = {
    "schema": POLICY_SCHEMA,
    "name": "bsi-tr-02102",
    "description": (
        "BSI TR-02102-1/-2: RSA/DH/DSA >= 3000 bit, ECC >= 250 bit, no SHA-1, "
        "no ECB, CBC only with MAC, TLS >= 1.2, hybrid PQC key exchange and signatures."
    ),
    "references": [
        "BSI TR-02102-1 Kryptographische Verfahren: Empfehlungen und Schlüssellängen",
        "BSI TR-02102-2 Verwendung von Transport Layer Security (TLS)",
    ],
    "classification": True,
    "min_key_sizes": {"RSA": 3000, "DH": 3000, "DSA": 3000, "ECC": 250},
    "flag_unknown_key_size": True,
    "forbidden_modes": ["ECB"],
    "forbidden_paddings": ["PKCS1V15"],
    "cbc_requires_mac": True,
    "require_hybrid": ["key-exchange", "signature"],
    "hybrid_exempt": ["SLH-DSA*", "SPHINCS*", "XMSS*", "LMS*", "HSS*"],
    "min_tls_version": "1.2",
    "tls_require_pqc_group": True,
    "severity_overrides": {"CBOM-TLS-NO-PQC-GROUP": "high"},
    "remediation_profile": "bsi",
}

_CNSA_SPEC = {
    "schema": POLICY_SCHEMA,
    "name": "nist-cnsa-2.0",
    "description": (
        "NSA CNSA 2.0: only AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, "
        "SLH-DSA, LMS and XMSS; TLS 1.3 with ML-KEM-1024."
    ),
    "references": [
        "NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)",
        "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS)",
    ],
    "classification": True,
    "allowed": [
        "AES-256*",
        "SHA-384",
        "SHA-512",
        "SHA2-384",
        "SHA2-512",
        "HMAC-SHA-384",
        "HMAC-SHA-512",
        "HMAC-SHA2-384",
        "HMAC-SHA2-512",
        "ML-KEM-1024*",
        "KYBER-1024*",
        "ML-DSA-87*",
        "DILITHIUM-5*",
        "SLH-DSA*",
        "SPHINCS+*",
        "LMS*",
        "HSS*",
        "XMSS*",
    ],
    "forbidden_modes": ["ECB"],
    "forbidden_paddings": ["PKCS1V15"],
    "min_tls_version": "1.3",
    "tls_require_pqc_group": True,
    "tls_allowed_groups": ["*MLKEM1024*", "*ML-KEM-1024*"],
    "tls_allowed_cipher_suites": ["TLS_AES_256_GCM_SHA384"],
    "severity_overrides": {"CBOM-QV-ALG": "high", "CBOM-TLS-NO-PQC-GROUP": "high"},
    "remediation_profile": "cnsa",
}

BUILTIN_POLICIES: Dict[str, Dict[str, Any]] = {
    "default": _DEFAULT_SPEC,
    "bsi-tr-02102": _BSI_SPEC,
    "nist-cnsa-2.0": _CNSA_SPEC,
}

_LIST_KEYS = (
    "references",
    "allowed",
    "forbidden_modes",
    "forbidden_paddings",
    "require_hybrid",
    "hybrid_exempt",
    "tls_allowed_groups",
    "tls_allowed_cipher_suites",
)
_BOOL_KEYS = (
    "classification",
    "flag_unknown_key_size",
    "cbc_requires_mac",
    "tls_require_pqc_group",
    "ignore_implemented_only",
)
_FAMILIES = ("RSA", "DH", "DSA", "ECC")
_REMEDIATION_PROFILES = ("default", "bsi", "cnsa")


def _normalise_spec(raw: Dict[str, Any], source: str) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise PolicyError(f"{source}: policy must be a JSON object")
    raw = dict(raw)
    base_name = raw.pop("extends", None)
    if base_name is not None:
        if base_name not in BUILTIN_POLICIES:
            raise PolicyError(
                f"{source}: 'extends' must be one of {', '.join(BUILTIN_POLICIES)}"
            )
        spec = _normalise_spec(BUILTIN_POLICIES[base_name], base_name)
    else:
        spec = copy.deepcopy(SPEC_DEFAULTS)

    unknown = sorted(set(raw) - set(SPEC_DEFAULTS))
    if unknown:
        raise PolicyError(f"{source}: unknown policy key(s): {', '.join(unknown)}")
    if raw.get("schema", POLICY_SCHEMA) != POLICY_SCHEMA:
        raise PolicyError(f"{source}: unsupported schema {raw.get('schema')!r}")

    for key, value in raw.items():
        if key in _LIST_KEYS:
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise PolicyError(f"{source}: '{key}' must be a list of strings")
        elif key in _BOOL_KEYS:
            if not isinstance(value, bool):
                raise PolicyError(f"{source}: '{key}' must be true or false")
        elif key in ("name", "description", "schema"):
            if not isinstance(value, str):
                raise PolicyError(f"{source}: '{key}' must be a string")
        spec[key] = copy.deepcopy(value)

    spec["forbidden"] = [_forbidden_entry(e, source) for e in spec["forbidden"]]
    sizes = spec["min_key_sizes"]
    if not isinstance(sizes, dict):
        raise PolicyError(f"{source}: 'min_key_sizes' must be an object")
    for family, bits in sizes.items():
        if family not in _FAMILIES:
            raise PolicyError(
                f"{source}: min_key_sizes family must be one of {', '.join(_FAMILIES)}"
            )
        if isinstance(bits, bool) or not isinstance(bits, int) or bits <= 0:
            raise PolicyError(f"{source}: min_key_sizes.{family} must be a positive integer")
    overrides = spec["severity_overrides"]
    if not isinstance(overrides, dict):
        raise PolicyError(f"{source}: 'severity_overrides' must be an object")
    for rule_id, severity in overrides.items():
        if rule_id not in RULES:
            raise PolicyError(f"{source}: unknown rule id in severity_overrides: {rule_id}")
        if severity not in SEVERITIES:
            raise PolicyError(f"{source}: invalid severity {severity!r} for {rule_id}")
    if parse_tls_version("tls", str(spec["min_tls_version"])) is None:
        raise PolicyError(f"{source}: invalid min_tls_version {spec['min_tls_version']!r}")
    if spec["remediation_profile"] not in _REMEDIATION_PROFILES:
        raise PolicyError(
            f"{source}: remediation_profile must be one of {', '.join(_REMEDIATION_PROFILES)}"
        )
    return spec


def _forbidden_entry(entry: Any, source: str) -> Dict[str, str]:
    if isinstance(entry, str):
        entry = {"pattern": entry}
    if not isinstance(entry, dict) or not isinstance(entry.get("pattern"), str):
        raise PolicyError(f"{source}: forbidden entries need a 'pattern' string")
    severity = entry.get("severity", RULES["CBOM-ALG-FORBIDDEN"].severity)
    if severity not in SEVERITIES:
        raise PolicyError(f"{source}: invalid severity {severity!r} in forbidden")
    unknown = set(entry) - {"pattern", "severity", "reason"}
    if unknown:
        raise PolicyError(f"{source}: unknown forbidden key(s): {', '.join(sorted(unknown))}")
    return {"pattern": entry["pattern"], "severity": severity, "reason": str(entry.get("reason", ""))}


def matches(pattern: str, subject: str) -> bool:
    """Case- and separator-insensitive glob match (``AES-256*`` ~ ``aes_256_gcm``)."""
    return fnmatchcase(compact(subject), compact(pattern))


def _any_match(patterns: List[str], subject: str) -> bool:
    return any(matches(p, subject) for p in patterns)


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #

_HYGIENE_MIN = {"RSA": 2048, "DH": 2048, "DSA": 2048, "ECC": 224}
_INACTIVE_STATES = {"deactivated": "medium", "suspended": "medium", "destroyed": "low"}


@dataclass
class Policy:
    name: str
    spec: Dict[str, Any]
    source: str = "builtin"

    @property
    def description(self) -> str:
        return self.spec.get("description", "")

    @property
    def remediation_profile(self) -> str:
        return self.spec["remediation_profile"]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "source": self.source,
            "references": list(self.spec.get("references", [])),
        }

    # ------------------------------------------------------------------ #

    def evaluate(
        self, bom: ParsedBOM, reference_time: Optional[datetime] = None
    ) -> List[Finding]:
        now = reference_time or datetime.now(timezone.utc)
        findings: List[Finding] = []
        for asset in bom.assets:
            emit = self._emitter(asset, findings)
            if emit is None:
                continue
            if asset.asset_type == ASSET_CERTIFICATE:
                self._check_certificate(asset, now, emit)
            elif asset.asset_type == ASSET_PROTOCOL:
                self._check_protocol(asset, emit)
            elif asset.asset_type == ASSET_RELATED_MATERIAL:
                self._check_material(asset, bom, now, emit)
            else:
                self._check_algorithm(asset, emit)
        # one finding per (rule, asset): keep the most severe
        unique: Dict[Tuple[str, Fingerprint], Finding] = {}
        for finding in findings:
            current = unique.get(finding.key)
            if current is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[current.severity]:
                unique[finding.key] = finding
        return sorted(unique.values(), key=_finding_sort_key)

    def _emitter(self, asset: ParsedAsset, sink: List[Finding]) -> Optional[Callable[..., None]]:
        implemented = asset.usage == USAGE_IMPLEMENTED
        if implemented and self.spec["ignore_implemented_only"]:
            return None
        overrides = self.spec["severity_overrides"]

        def emit(rule_id: str, message: str, severity: Optional[str] = None) -> None:
            sev = overrides.get(rule_id) or severity or RULES[rule_id].severity
            if implemented:
                sev = _downgrade(sev)
                message = f"{message} (only implemented by {', '.join(asset.provided_by)}, not used)"
            sink.append(Finding(rule_id, sev, message, asset))

        return emit

    # ---------------------------------------------------------- algorithms

    def _check_classification(self, asset: ParsedAsset, emit, label: str) -> None:
        if not self.spec["classification"]:
            return
        if BROKEN in asset.categories:
            emit("CBOM-BROKEN-ALG", f"{label} is a broken legacy algorithm")
        elif VULNERABLE in asset.categories:
            emit("CBOM-QV-ALG", f"{label} is quantum-vulnerable")

    def _check_algorithm(self, asset: ParsedAsset, emit) -> None:
        spec = self.spec
        label = asset.raw_name
        self._check_classification(asset, emit, label)

        if asset.mode and _any_match(spec["forbidden_modes"], asset.mode):
            emit("CBOM-WEAK-MODE", f"{label} uses the insecure {asset.mode.upper()} mode")
        if asset.padding and _any_match(spec["forbidden_paddings"], asset.padding):
            emit("CBOM-WEAK-PADDING", f"{label} uses the insecure {asset.padding.upper()} padding")
        if spec["cbc_requires_mac"] and asset.cbc_without_mac:
            emit("CBOM-CBC-NO-MAC", f"{label} uses CBC without a MAC (encrypt-then-MAC required)")

        self._check_key_size(asset, emit, label, asset.subject)
        self._check_hybrid(asset, emit, label)
        self._check_lists(asset.subject, emit, label)

    def _check_key_size(self, asset: ParsedAsset, emit, label: str, subject: str) -> None:
        minimums = self.spec["min_key_sizes"]
        family = asymmetric_family(subject)
        if family is None or family not in minimums:
            return
        size = asset.curve_size if family == "ECC" else asset.key_size
        if size is None:
            if self.spec["flag_unknown_key_size"]:
                emit("CBOM-KEY-SIZE-UNKNOWN",
                     f"{label}: {family} key size is not declared (minimum {minimums[family]} bit)")
            return
        if size < minimums[family]:
            emit("CBOM-KEY-SIZE",
                 f"{label}: {family} key size {size} bit is below the minimum of {minimums[family]} bit")

    def _hybrid_scope(self, asset: ParsedAsset) -> bool:
        for entry in self.spec["require_hybrid"]:
            group = HYBRID_GROUPS.get(entry)
            if group is not None:
                if asset.primitive in group:
                    return True
            elif matches(entry, asset.subject):
                return True
        return False

    def _check_hybrid(self, asset: ParsedAsset, emit, label: str) -> None:
        if not self.spec["require_hybrid"] or not self._hybrid_scope(asset):
            return
        if _any_match(self.spec["hybrid_exempt"], asset.subject) or is_hybrid(asset.subject):
            return
        if is_pqc(asset.subject):
            emit("CBOM-PQC-NOT-HYBRID", f"{label} is used without a classical hybrid partner")
        elif asymmetric_family(asset.subject) is not None or VULNERABLE in asset.categories:
            emit("CBOM-HYBRID-REQUIRED", f"{label} is classical-only; a hybrid PQC scheme is required")

    def _check_lists(self, subject: str, emit, label: str) -> None:
        allowed = self.spec["allowed"]
        if allowed and not _any_match(allowed, subject):
            emit("CBOM-ALG-NOT-ALLOWED", f"{label} is not on the {self.name} allowlist")
        for entry in self.spec["forbidden"]:
            if matches(entry["pattern"], subject):
                reason = f": {entry['reason']}" if entry["reason"] else ""
                emit("CBOM-ALG-FORBIDDEN",
                     f"{label} matches forbidden pattern {entry['pattern']!r}{reason}",
                     entry["severity"])
                break

    # -------------------------------------------------------- certificates

    def _check_certificate(self, cert: ParsedAsset, now: datetime, emit) -> None:
        label = cert.subject_name or cert.raw_name
        if cert.not_valid_after and cert.not_valid_after < now:
            emit("CBOM-CERT-EXPIRED",
                 f"certificate {label} expired on {cert.not_valid_after.date().isoformat()}")
        if cert.not_valid_before and cert.not_valid_before > now:
            emit("CBOM-CERT-NOT-YET-VALID",
                 f"certificate {label} is not valid before {cert.not_valid_before.date().isoformat()}")

        algorithms = list(dict.fromkeys(
            a for a in (cert.signature_algorithm, cert.public_key_algorithm) if a
        ))
        if BROKEN in cert.categories:
            emit("CBOM-CERT-WEAK-SIG",
                 f"certificate {label} uses a broken algorithm ({', '.join(algorithms)})")
        elif VULNERABLE in cert.categories and self.spec["classification"]:
            emit("CBOM-CERT-QV",
                 f"certificate {label} uses quantum-vulnerable algorithms ({', '.join(algorithms)})")

        if cert.public_key_algorithm:
            self._check_key_size(cert, emit, f"certificate {label}", cert.public_key_algorithm)
        for algorithm in algorithms:
            self._check_lists(algorithm, emit, f"certificate {label} ({algorithm})")

    # ----------------------------------------------------------- protocols

    def _check_protocol(self, proto: ParsedAsset, emit) -> None:
        spec = self.spec
        label = f"{proto.raw_name} [{proto.bom_ref}]" if proto.bom_ref else proto.raw_name
        ptype = (proto.protocol_type or "").lower()
        if ptype == "ssh" and (proto.protocol_version or "").strip().startswith("1"):
            emit("CBOM-SSH-VERSION", f"{label} uses SSH protocol version {proto.protocol_version}")
        if not proto.is_tls:
            return

        minimum = parse_tls_version("tls", str(spec["min_tls_version"]))
        if proto.tls_version is not None and minimum and proto.tls_version < minimum:
            severity = "critical" if proto.tls_version[0] == 0 else None
            emit("CBOM-TLS-VERSION",
                 f"{label} uses {format_tls_version(proto.tls_version)}; "
                 f"minimum is {format_tls_version(minimum)}",
                 severity)

        weak = [s for s in proto.cipher_suites if is_weak_cipher_suite(s)]
        if weak:
            emit("CBOM-TLS-WEAK-SUITE", f"{label} offers weak cipher suites: {', '.join(weak)}")
        allowed_suites = spec["tls_allowed_cipher_suites"]
        if allowed_suites:
            bad = [s for s in proto.cipher_suites if not _any_match(allowed_suites, s)]
            if bad:
                emit("CBOM-TLS-SUITE-NOT-ALLOWED",
                     f"{label} offers cipher suites outside the allowlist: {', '.join(bad)}")

        if spec["tls_require_pqc_group"] and not proto.has_pqc_group:
            groups = ", ".join(proto.tls_groups) if proto.tls_groups else "none declared"
            emit("CBOM-TLS-NO-PQC-GROUP",
                 f"{label} has no hybrid/PQC key exchange group (groups: {groups})")
        allowed_groups = spec["tls_allowed_groups"]
        if allowed_groups:
            bad = [g for g in proto.tls_groups if not _any_match(allowed_groups, g)]
            if bad:
                emit("CBOM-TLS-GROUP-NOT-ALLOWED",
                     f"{label} offers key exchange groups outside the allowlist: {', '.join(bad)}")

    # ------------------------------------------------- related material

    def _check_material(self, material: ParsedAsset, bom: ParsedBOM, now: datetime, emit) -> None:
        label = material.raw_name
        state = material.state
        if state == "compromised":
            emit("CBOM-KEY-COMPROMISED", f"{label} is compromised (NIST SP 800-57)")
        elif state in _INACTIVE_STATES:
            emit("CBOM-KEY-INACTIVE", f"{label} is in state '{state}' but still referenced",
                 _INACTIVE_STATES[state])
        if material.expiration and material.expiration < now:
            emit("CBOM-KEY-EXPIRED",
                 f"{label} expired on {material.expiration.date().isoformat()}")
        if material.has_value and (material.material_type in CREDENTIAL_MATERIAL_TYPES):
            emit("CBOM-HARDCODED-SECRET", f"{label} ({material.material_type}) carries a literal value")

        algorithm = bom.resolve(material.algorithm_ref)
        if material.size and (material.material_type in SECRET_MATERIAL_TYPES
                              or material.material_type in ("public-key",)):
            self._check_material_size(material, algorithm, emit, label)

    def _check_material_size(self, material, algorithm, emit, label) -> None:
        subject = algorithm.subject if algorithm is not None else ""
        family = asymmetric_family(subject) if subject else None
        if family is not None and not is_pqc(subject):
            minimum = _HYGIENE_MIN[family]
            if material.size < minimum:
                emit("CBOM-KEY-WEAK-SIZE",
                     f"{label}: {family} key of {material.size} bit (minimum {minimum} bit)")
        elif algorithm is not None and algorithm.primitive in SYMMETRIC_PRIMITIVES | {"mac"}:
            if material.size < 128:
                emit("CBOM-KEY-WEAK-SIZE", f"{label}: symmetric key of {material.size} bit (minimum 128 bit)")
        elif material.material_type == "secret-key" and material.size < 128:
            emit("CBOM-KEY-WEAK-SIZE", f"{label}: secret key of {material.size} bit (minimum 128 bit)")


def _finding_sort_key(finding: Finding):
    return (-SEVERITY_RANK[finding.severity], finding.rule_id, finding.asset.fingerprint)


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def get_policy(name: str = "default", policy_file: Optional[Union[str, Path]] = None) -> Policy:
    """Return a built-in profile or load a custom one.

    ``name == "custom"`` requires ``policy_file``. A ``policy_file`` given
    together with a built-in name is rejected to avoid ambiguity.
    """
    if name == "custom":
        if policy_file is None:
            raise PolicyError("--policy custom requires --policy-file")
        return load_policy_file(policy_file)
    if policy_file is not None:
        raise PolicyError("--policy-file can only be used with --policy custom")
    if name not in BUILTIN_POLICIES:
        raise PolicyError(
            f"unknown policy {name!r}; choose one of {', '.join([*BUILTIN_POLICIES, 'custom'])}"
        )
    return Policy(name, _normalise_spec(BUILTIN_POLICIES[name], name))


def load_policy_file(path: Union[str, Path]) -> Policy:
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {p}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"invalid JSON in policy file {p}: {exc.msg} (line {exc.lineno})") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy file {p}: {exc}") from exc
    spec = _normalise_spec(raw, str(p))
    return Policy(spec.get("name") or "custom", spec, source=str(p))
