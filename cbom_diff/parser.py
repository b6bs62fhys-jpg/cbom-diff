"""Rich parser for CycloneDX 1.6 / 1.7 Cryptography Bills of Materials.

Where :mod:`cbom_diff.engine` reduces every asset to a name-based fingerprint,
this module understands all four CBOM asset types defined under
``cryptoProperties.assetType``:

* ``algorithm``: primitive, variant, algorithmFamily, parameterSetIdentifier,
  mode, padding, (elliptic) curve, nistQuantumSecurityLevel
* ``certificate``: subject/issuer, validity period, signature algorithm and
  subject public key (resolved through ``*Ref`` fields)
* ``protocol``: type, version, cipher suites and TLS groups
* ``related-crypto-material``: type, size, NIST SP 800-57 state, algorithmRef

It also resolves the BOM ``dependencies`` graph to tell whether an asset is
actually *used* (``dependsOn``) or only *implemented* by a library
(``provides``).

The parser records facts only. Severity and compliance decisions are made in
:mod:`cbom_diff.policies`.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from . import engine as _engine
from .engine import (
    BROKEN,
    SAFE,
    UNCLASSIFIED,
    VULNERABLE,
    Fingerprint,
    asset_from_component,
    classify,
    normalize_algorithm_name,
    primary_category,
    select_crypto_components,
    spec_version_warning,
)

__all__ = [
    "ASSET_ALGORITHM",
    "ASSET_CERTIFICATE",
    "ASSET_PROTOCOL",
    "ASSET_RELATED_MATERIAL",
    "KEY_EXCHANGE_PRIMITIVES",
    "SIGNATURE_PRIMITIVES",
    "SYMMETRIC_PRIMITIVES",
    "USAGE_IMPLEMENTED",
    "USAGE_UNKNOWN",
    "USAGE_USED",
    "Occurrence",
    "ParsedAsset",
    "ParsedBOM",
    "asymmetric_family",
    "compact",
    "curve_bits",
    "format_tls_version",
    "infer_primitive",
    "is_hybrid",
    "is_pqc",
    "parse_bom",
    "parse_datetime",
    "parse_tls_version",
]

ASSET_ALGORITHM = "algorithm"
ASSET_CERTIFICATE = "certificate"
ASSET_PROTOCOL = "protocol"
ASSET_RELATED_MATERIAL = "related-crypto-material"
ASSET_UNKNOWN = "unknown"
KNOWN_ASSET_TYPES = frozenset(
    {ASSET_ALGORITHM, ASSET_CERTIFICATE, ASSET_PROTOCOL, ASSET_RELATED_MATERIAL}
)

USAGE_USED = "used"
USAGE_IMPLEMENTED = "implemented"
USAGE_UNKNOWN = "unknown"

#: Primitives whose recorded traffic is exposed to "harvest now, decrypt later".
KEY_EXCHANGE_PRIMITIVES = frozenset({"key-agree", "kem", "pke"})
SIGNATURE_PRIMITIVES = frozenset({"signature"})
SYMMETRIC_PRIMITIVES = frozenset({"block-cipher", "stream-cipher", "ae"})
MAC_PRIMITIVES = frozenset({"mac"})
HASH_PRIMITIVES = frozenset({"hash", "xof"})

#: related-crypto-material types that hold secret key material.
SECRET_MATERIAL_TYPES = frozenset(
    {"private-key", "secret-key", "shared-secret", "key", "secret", "seed"}
)
CREDENTIAL_MATERIAL_TYPES = frozenset({"password", "credential", "token", "secret"})


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

_COMPACT = re.compile(r"[\s_\-.]+")


def compact(text: Any) -> str:
    """Upper-case and drop separators: ``"ML-KEM_1024"`` -> ``"MLKEM1024"``."""
    return _COMPACT.sub("", str(text).upper())


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _str_or_none(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text or None


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(str(value).strip())
    except ValueError:
        return None


_FRACTION = re.compile(r"\.(\d+)")


def parse_datetime(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 date/time into an aware UTC datetime.

    Accepts ``2025-01-01``, ``2025-01-01T12:00:00Z`` and offsets. Returns
    ``None`` for empty input and raises :class:`ValueError` for garbage.
    """
    text = _str_or_none(value)
    if text is None:
        return None
    if text[-1] in "Zz":
        text = text[:-1] + "+00:00"
    # Python 3.10 only accepts 3 or 6 fractional digits: normalise to 6
    text = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        # Python 3.10 is strict about fractional seconds; fall back to the date.
        day = date.fromisoformat(text[:10])
        parsed = datetime(day.year, day.month, day.day)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


# --------------------------------------------------------------------------- #
# Algorithm knowledge
# --------------------------------------------------------------------------- #

_CURVE_RULES: List[Tuple["re.Pattern[str]", Optional[int]]] = [
    (re.compile(r"(?:CURVE|X|ED)25519"), 255),
    (re.compile(r"(?:CURVE|X|ED)448"), 448),
    (re.compile(r"SEC[PT](\d{3})[RK]\d"), None),
    (re.compile(r"PRIME(\d{3})V\d"), None),
    (re.compile(r"BRAINPOOL-?P?(\d{3})[RT]\d"), None),
    (re.compile(r"NIST-?P-?(\d{3})"), None),
    (re.compile(r"(?<![A-Z0-9])P-?(\d{3})(?![0-9])"), None),
]


def curve_bits(text: Optional[str]) -> Optional[int]:
    """Return the field size in bits of a named elliptic curve, if recognisable."""
    if not text:
        return None
    subject = normalize_algorithm_name(text)
    for pattern, fixed in _CURVE_RULES:
        match = pattern.search(subject)
        if match:
            return fixed if fixed is not None else int(match.group(1))
    return None


_FAMILY_ECC = re.compile(
    r"ECDSA|ECDH|ECMQV|(?<![A-Z])ECC?(?![A-Z])|EDDSA|X25519|X448|ED25519|ED448"
    r"|SEC[PT]\d|BRAINPOOL|(?<![A-Z0-9])P-?(?:192|224|256|384|521)(?![0-9])"
)
_FAMILY_RSA = re.compile(r"RSA")
_FAMILY_DH = re.compile(r"(?<![A-Z])(?:FF)?DHE?(?![A-Z])|FFDHE|DIFFIE|MODP")
_FAMILY_DSA = re.compile(r"(?<!ML-)(?<!ML)(?<!SLH-)(?<!SLH)(?<!EC)(?<!ED)DSA")


def asymmetric_family(subject: str) -> Optional[str]:
    """Classify a classical public-key algorithm as RSA, DH, DSA or ECC."""
    s = normalize_algorithm_name(subject)
    if _FAMILY_RSA.search(s):
        return "RSA"
    if _FAMILY_ECC.search(s):
        return "ECC"
    if _FAMILY_DH.search(s):
        return "DH"
    if _FAMILY_DSA.search(s):
        return "DSA"
    return None


def is_pqc(subject: str) -> bool:
    """True if the name contains a post-quantum algorithm."""
    return _engine._has_pqc(normalize_algorithm_name(subject))


def is_hybrid(subject: str) -> bool:
    """True for a classical + PQC combination such as ``X25519MLKEM768``."""
    return is_pqc(subject) and asymmetric_family(subject) is not None


_KEY_SIZE = re.compile(r"(?:RSA|DHE?|DSA|FFDHE|MODP)[A-Z]*-?(\d{3,5})(?![0-9])")


def _key_size_from(subject: str, parameter_set: Optional[str]) -> Optional[int]:
    size = _int_or_none(parameter_set)
    if size is not None and asymmetric_family(subject) in ("RSA", "DH", "DSA"):
        return size
    match = _KEY_SIZE.search(normalize_algorithm_name(subject))
    if match:
        return int(match.group(1))
    return size


_PRIMITIVE_HINTS: List[Tuple["re.Pattern[str]", str]] = [
    (re.compile(r"ML-?KEM|KYBER|HQC|MCELIECE|FRODO"), "kem"),
    (re.compile(r"ML-?DSA|DILITHIUM|SLH-?DSA|SPHINCS|XMSS|(?<![A-Z])LMS|(?<![A-Z])HSS"), "signature"),
    (re.compile(r"ECDSA|EDDSA|ED25519|ED448|(?<![A-Z])DSA|WITH-?RSA|RSASSA|RSA-?PSS|WITH"), "signature"),
    (re.compile(r"ECDH|X25519|X448|(?<![A-Z])(?:FF)?DHE?(?![A-Z])|DIFFIE|ECMQV"), "key-agree"),
    (re.compile(r"RSA"), "pke"),
    (re.compile(r"HMAC|CMAC|GMAC|KMAC"), "mac"),
    (re.compile(r"GCM|CCM|POLY1305|OCB|SIV"), "ae"),
    (re.compile(r"(?<![A-Z])(?:AES|CAMELLIA|ARIA|SM4|DES|3DES|TDEA|BLOWFISH|IDEA|SEED)"), "block-cipher"),
    (re.compile(r"CHACHA|SALSA|RC4|ARCFOUR"), "stream-cipher"),
    (re.compile(r"PBKDF|HKDF|SCRYPT|ARGON|BCRYPT"), "kdf"),
    (re.compile(r"SHAKE"), "xof"),
    (re.compile(r"SHA|MD5|BLAKE|RIPEMD|SM3"), "hash"),
    (re.compile(r"DRBG"), "drbg"),
]


def infer_primitive(subject: str, declared: Optional[str] = None) -> str:
    """Return the declared CycloneDX primitive or infer one from the name."""
    if declared and declared not in ("unknown", "other"):
        return declared
    s = normalize_algorithm_name(subject)
    for pattern, primitive in _PRIMITIVE_HINTS:
        if pattern.search(s):
            return primitive
    return declared or "unknown"


_MODES = ("ECB", "CBC", "GCM", "CCM", "CTR", "OFB", "CFB", "XTS", "SIV", "OCB", "KW", "KWP")
_TOKEN_SPLIT = re.compile(r"[-/_ +]+")
_PKCS1V15 = re.compile(r"PKCS1V?15")
_MAC_IN_NAME = re.compile(r"HMAC|CMAC|GMAC|POLY1305|KMAC")


def _mode_from(subject: str, declared: Optional[str]) -> Optional[str]:
    if declared and declared.lower() not in ("unknown", "other"):
        return declared.lower()
    for token in _TOKEN_SPLIT.split(normalize_algorithm_name(subject)):
        if token in _MODES:
            return token.lower()
    return None


def _padding_from(subject: str, declared: Optional[str]) -> Optional[str]:
    if declared and declared.lower() not in ("unknown", "other"):
        return compact(declared).lower()
    c = compact(subject)
    if _PKCS1V15.search(c):
        return "pkcs1v15"
    if "OAEP" in c:
        return "oaep"
    if "PSS" in c:
        return "pss"
    return None


# --------------------------------------------------------------------------- #
# Protocols
# --------------------------------------------------------------------------- #

_SSL_VERSION = re.compile(r"SSL-?V?(\d)")
_DOTTED = re.compile(r"(\d+)\.(\d+)")
_DTLS_MAP = {(1, 0): (1, 1), (1, 2): (1, 2), (1, 3): (1, 3)}


def parse_tls_version(
    protocol_type: Optional[str], version: Optional[str], name: Optional[str] = None
) -> Optional[Tuple[int, int]]:
    """Map a TLS/SSL/DTLS version to a comparable tuple.

    SSLv2/SSLv3 become ``(0, 2)``/``(0, 3)`` so they sort below TLS 1.0
    ``(1, 0)``. DTLS versions are mapped to their TLS equivalents.
    """
    ptype = (protocol_type or "").lower()
    text = (version or "").strip().upper().replace(" ", "")
    if not text and name:
        text = normalize_algorithm_name(name).replace("-", "")
    if not text:
        return None
    is_dtls = ptype == "dtls" or "DTLS" in text
    ssl = _SSL_VERSION.search(text)
    if ssl or ptype == "ssl":
        digit = ssl.group(1) if ssl else (re.search(r"(\d)", text) or [None, None])[1]
        return (0, int(digit)) if digit else None
    dotted = _DOTTED.search(text)
    if dotted:
        parsed = (int(dotted.group(1)), int(dotted.group(2)))
    else:
        digits = re.search(r"V?1(\d)$", text)
        if not digits:
            return None
        parsed = (1, int(digits.group(1)))
    if is_dtls:
        return _DTLS_MAP.get(parsed, parsed)
    return parsed


def format_tls_version(version: Optional[Tuple[int, int]]) -> str:
    if version is None:
        return "unknown"
    if version[0] == 0:
        return f"SSLv{version[1]}"
    return f"TLS {version[0]}.{version[1]}"


_WEAK_SUITE = re.compile(
    r"RC4|(?<![A-Z0-9])3?DES(?![A-Z])|3DES|DES-?CBC|NULL|EXPORT|(?<![A-Z])EXP(?![A-Z])"
    r"|(?<![A-Z])MD5|ANON|IDEA|RC2"
)


def is_weak_cipher_suite(name: str) -> bool:
    return bool(_WEAK_SUITE.search(normalize_algorithm_name(name)))


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Occurrence:
    location: str
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"location": self.location, "line": self.line}


def _merge_categories(*sets: Iterable[str]) -> FrozenSet[str]:
    merged = set()
    for s in sets:
        merged.update(s)
    if BROKEN in merged or VULNERABLE in merged:
        merged.discard(SAFE)
    return frozenset(merged)


@dataclass
class ParsedAsset:
    """One cryptographic asset with all facts the policies and scoring need."""

    name: str
    raw_name: str
    asset_type: str
    primitive: str
    fingerprint: Fingerprint
    location: str
    bom_ref: Optional[str] = None
    occurrences: List[Occurrence] = field(default_factory=list)
    subject: str = ""
    categories: FrozenSet[str] = frozenset()
    usage: str = USAGE_UNKNOWN
    used_by: List[str] = field(default_factory=list)
    provided_by: List[str] = field(default_factory=list)

    # algorithm
    variant: Optional[str] = None
    family: Optional[str] = None
    parameter_set: Optional[str] = None
    mode: Optional[str] = None
    padding: Optional[str] = None
    curve: Optional[str] = None
    nist_quantum_level: Optional[int] = None
    key_size: Optional[int] = None
    curve_size: Optional[int] = None
    cbc_without_mac: bool = False

    # certificate
    subject_name: Optional[str] = None
    issuer_name: Optional[str] = None
    not_valid_before: Optional[datetime] = None
    not_valid_after: Optional[datetime] = None
    signature_algorithm_ref: Optional[str] = None
    subject_public_key_ref: Optional[str] = None
    signature_algorithm: Optional[str] = None
    signature_categories: FrozenSet[str] = frozenset()
    public_key_algorithm: Optional[str] = None
    public_key_categories: FrozenSet[str] = frozenset()

    # protocol
    protocol_type: Optional[str] = None
    protocol_version: Optional[str] = None
    tls_version: Optional[Tuple[int, int]] = None
    cipher_suites: List[str] = field(default_factory=list)
    cipher_suite_refs: List[str] = field(default_factory=list)
    tls_groups: List[str] = field(default_factory=list)

    # related-crypto-material
    material_type: Optional[str] = None
    state: Optional[str] = None
    size: Optional[int] = None
    algorithm_ref: Optional[str] = None
    expiration: Optional[datetime] = None
    has_value: bool = False

    # ------------------------------------------------------------------ #

    @property
    def category(self) -> str:
        return primary_category(self.categories)

    @property
    def is_tls(self) -> bool:
        ptype = (self.protocol_type or "").lower()
        return ptype in ("tls", "dtls", "ssl") or (
            self.asset_type == ASSET_PROTOCOL
            and bool(re.search(r"TLS|SSL", self.name))
        )

    @property
    def has_pqc_group(self) -> bool:
        return any(is_pqc(g) for g in self.tls_groups)

    @property
    def is_hybrid(self) -> bool:
        return is_hybrid(self.subject)

    @property
    def is_pqc(self) -> bool:
        return is_pqc(self.subject)

    @property
    def family_name(self) -> Optional[str]:
        """Classical public-key family (RSA, DH, DSA, ECC) of this asset."""
        return asymmetric_family(self.subject)

    def references(self) -> List[str]:
        refs = [
            self.signature_algorithm_ref,
            self.subject_public_key_ref,
            self.algorithm_ref,
            *self.cipher_suite_refs,
        ]
        return [r for r in refs if r]

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "name": self.name,
            "raw_name": self.raw_name,
            "asset_type": self.asset_type,
            "primitive": self.primitive,
            "location": self.location,
            "bom_ref": self.bom_ref,
            "category": self.category,
            "categories": sorted(self.categories),
            "usage": self.usage,
        }
        if self.occurrences:
            data["occurrences"] = [o.to_dict() for o in self.occurrences]
        if self.provided_by:
            data["provided_by"] = list(self.provided_by)
        if self.used_by:
            data["used_by"] = list(self.used_by)
        optional = {
            "mode": self.mode,
            "padding": self.padding,
            "curve": self.curve,
            "key_size": self.key_size,
            "nist_quantum_security_level": self.nist_quantum_level,
            "protocol_type": self.protocol_type,
            "protocol_version": self.protocol_version,
            "signature_algorithm": self.signature_algorithm,
            "public_key_algorithm": self.public_key_algorithm,
            "not_valid_after": self.not_valid_after.isoformat() if self.not_valid_after else None,
            "material_type": self.material_type,
            "state": self.state,
            "size": self.size,
        }
        data.update({k: v for k, v in optional.items() if v is not None})
        if self.tls_groups:
            data["tls_groups"] = list(self.tls_groups)
        if self.cipher_suites:
            data["cipher_suites"] = list(self.cipher_suites)
        return data


@dataclass
class ParsedBOM:
    assets: List[ParsedAsset]
    by_ref: Dict[str, ParsedAsset]
    spec_version: Optional[str]
    warnings: List[str] = field(default_factory=list)
    has_dependencies: bool = False

    def resolve(self, ref: Optional[str]) -> Optional[ParsedAsset]:
        return self.by_ref.get(ref) if ref else None

    def of_type(self, asset_type: str) -> List[ParsedAsset]:
        return [a for a in self.assets if a.asset_type == asset_type]


# --------------------------------------------------------------------------- #
# Component parsing
# --------------------------------------------------------------------------- #


def _occurrences(component: Dict[str, Any]) -> List[Occurrence]:
    result = []
    seen = set()
    for occ in _as_list(_as_dict(component.get("evidence")).get("occurrences")):
        if not isinstance(occ, dict) or not occ.get("location"):
            continue
        item = Occurrence(str(occ["location"]).strip(), _int_or_none(occ.get("line")))
        if item.location and item not in seen:
            seen.add(item)
            result.append(item)
    return sorted(result, key=lambda o: (o.location, o.line or 0))


def _names(values: Any) -> List[str]:
    names = []
    for item in _as_list(values):
        name = item.get("name") if isinstance(item, dict) else item
        text = _str_or_none(name)
        if text:
            names.append(text)
    return names


def _date_field(props: Dict[str, Any], key: str, owner: str, warnings: List[str]):
    try:
        return parse_datetime(props.get(key))
    except ValueError:
        warnings.append(f"{owner}: invalid date in {key}: {props.get(key)!r}")
        return None


def _parse_component(component: Dict[str, Any], warnings: List[str]) -> ParsedAsset:
    legacy = asset_from_component(component)
    crypto = _as_dict(component.get("cryptoProperties"))
    asset_type = str(crypto.get("assetType") or "").strip().lower() or ASSET_UNKNOWN
    owner = legacy.bom_ref or legacy.raw_name
    if asset_type not in KNOWN_ASSET_TYPES:
        if asset_type != ASSET_UNKNOWN:
            warnings.append(f"{owner}: unknown assetType {asset_type!r}")
        asset_type = ASSET_ALGORITHM if crypto.get("algorithmProperties") else ASSET_UNKNOWN

    asset = ParsedAsset(
        name=legacy.name,
        raw_name=legacy.raw_name,
        asset_type=asset_type,
        primitive=legacy.primitive,
        fingerprint=legacy.fingerprint,
        location=legacy.location,
        bom_ref=legacy.bom_ref,
        occurrences=_occurrences(component),
        subject=legacy.name,
    )

    if asset_type == ASSET_ALGORITHM or asset_type == ASSET_UNKNOWN:
        _parse_algorithm(asset, crypto)
    elif asset_type == ASSET_CERTIFICATE:
        _parse_certificate(asset, component, crypto, owner, warnings)
    elif asset_type == ASSET_PROTOCOL:
        _parse_protocol(asset, crypto)
    elif asset_type == ASSET_RELATED_MATERIAL:
        _parse_related_material(asset, crypto, owner, warnings)
    return asset


def _parse_algorithm(asset: ParsedAsset, crypto: Dict[str, Any]) -> None:
    props = _as_dict(crypto.get("algorithmProperties"))
    asset.variant = _str_or_none(props.get("variant"))
    asset.family = _str_or_none(props.get("algorithmFamily"))
    asset.parameter_set = _str_or_none(props.get("parameterSetIdentifier"))
    asset.curve = _str_or_none(props.get("ellipticCurve")) or _str_or_none(props.get("curve"))
    asset.nist_quantum_level = _int_or_none(props.get("nistQuantumSecurityLevel"))

    # Classification subject: name (+ parameter set), else variant, else family.
    candidates = [(asset.raw_name, asset.parameter_set)]
    if asset.variant:
        candidates.append((asset.variant, asset.parameter_set))
    if asset.family:
        candidates.append((asset.family, asset.parameter_set))
    subject = _engine._classification_subject(asset.raw_name, asset.parameter_set)
    categories: FrozenSet[str] = frozenset()
    for name, param in candidates:
        cats = classify(name, param)
        if cats:
            subject = _engine._classification_subject(name, param)
            categories = cats
            break
    if asset.curve and asset.curve.upper() not in subject:
        subject = f"{subject}-{normalize_algorithm_name(asset.curve)}"
    asset.subject = subject

    declared = _str_or_none(props.get("primitive"))
    asset.primitive = infer_primitive(subject, declared.lower() if declared else None)

    if not categories and asset.nist_quantum_level == 0 and (
        asset.primitive in KEY_EXCHANGE_PRIMITIVES | SIGNATURE_PRIMITIVES
    ):
        categories = frozenset({VULNERABLE})
    asset.categories = categories

    asset.mode = _mode_from(subject, _str_or_none(props.get("mode")))
    asset.padding = _padding_from(subject, _str_or_none(props.get("padding")))
    asset.key_size = _key_size_from(subject, asset.parameter_set)
    asset.curve_size = curve_bits(asset.curve) or curve_bits(subject)


def _parse_certificate(asset, component, crypto, owner, warnings) -> None:
    props = _as_dict(crypto.get("certificateProperties"))
    asset.primitive = "certificate"
    asset.subject_name = _str_or_none(props.get("subjectName"))
    asset.issuer_name = _str_or_none(props.get("issuerName"))
    asset.not_valid_before = _date_field(props, "notValidBefore", owner, warnings)
    asset.not_valid_after = _date_field(props, "notValidAfter", owner, warnings)
    asset.signature_algorithm_ref = _str_or_none(props.get("signatureAlgorithmRef"))
    asset.subject_public_key_ref = _str_or_none(props.get("subjectPublicKeyRef"))


def _parse_protocol(asset: ParsedAsset, crypto: Dict[str, Any]) -> None:
    props = _as_dict(crypto.get("protocolProperties"))
    asset.primitive = "protocol"
    asset.protocol_type = (_str_or_none(props.get("type")) or "").lower() or None
    asset.protocol_version = _str_or_none(props.get("version"))
    groups = _names(props.get("tlsGroups"))
    suites = []
    refs = []
    for suite in _as_list(props.get("cipherSuites")):
        if isinstance(suite, dict):
            name = _str_or_none(suite.get("name"))
            if name:
                suites.append(name)
            refs.extend(str(r) for r in _as_list(suite.get("algorithms")) if r)
            groups.extend(_names(suite.get("tlsGroups")))
        elif _str_or_none(suite):
            suites.append(str(suite).strip())
    refs.extend(str(r) for r in _as_list(props.get("cryptoRefArray")) if r)
    asset.cipher_suites = suites
    asset.cipher_suite_refs = refs
    asset.tls_groups = list(dict.fromkeys(groups))
    if asset.is_tls:
        asset.tls_version = parse_tls_version(
            asset.protocol_type, asset.protocol_version, asset.raw_name
        )


def _parse_related_material(asset, crypto, owner, warnings) -> None:
    props = _as_dict(crypto.get("relatedCryptoMaterialProperties"))
    asset.material_type = (_str_or_none(props.get("type")) or "").lower() or None
    asset.state = (_str_or_none(props.get("state")) or "").lower() or None
    asset.size = _int_or_none(props.get("size"))
    asset.algorithm_ref = _str_or_none(props.get("algorithmRef"))
    asset.expiration = _date_field(props, "expirationDate", owner, warnings)
    asset.has_value = props.get("value") not in (None, "")


# --------------------------------------------------------------------------- #
# BOM parsing and cross-asset resolution
# --------------------------------------------------------------------------- #


def _is_mac_asset(asset: ParsedAsset) -> bool:
    return asset.primitive in MAC_PRIMITIVES or bool(_MAC_IN_NAME.search(asset.subject))


def parse_bom(doc: Dict[str, Any]) -> ParsedBOM:
    """Parse a loaded CycloneDX document into a :class:`ParsedBOM`."""
    warnings: List[str] = []
    version_warning = spec_version_warning(doc)
    if version_warning:
        warnings.append(version_warning)

    assets = [_parse_component(c, warnings) for c in select_crypto_components(doc)]
    by_ref: Dict[str, ParsedAsset] = {}
    for asset in assets:
        if asset.bom_ref:
            if asset.bom_ref in by_ref:
                warnings.append(f"duplicate bom-ref {asset.bom_ref!r}")
            by_ref.setdefault(asset.bom_ref, asset)

    bom = ParsedBOM(
        assets=assets,
        by_ref=by_ref,
        spec_version=_str_or_none(doc.get("specVersion")),
        warnings=warnings,
    )
    _resolve_dependencies(bom, doc.get("dependencies"))
    _resolve_related_material(bom)
    _resolve_certificates(bom)
    _resolve_protocols(bom)
    _detect_cbc_without_mac(bom)
    return bom


def _resolve_dependencies(bom: ParsedBOM, dependencies: Any) -> None:
    used_by: Dict[str, set] = defaultdict(set)
    provided_by: Dict[str, set] = defaultdict(set)
    deps = _as_list(dependencies)
    bom.has_dependencies = bool(deps)
    for dep in deps:
        if not isinstance(dep, dict) or not dep.get("ref"):
            continue
        ref = str(dep["ref"])
        for target in _as_list(dep.get("dependsOn")):
            used_by[str(target)].add(ref)
        for target in _as_list(dep.get("provides")):
            provided_by[str(target)].add(ref)

    # crypto-internal references (cert -> signature algorithm, ...) count as use
    referenced_by: Dict[str, set] = defaultdict(set)
    for asset in bom.assets:
        for ref in asset.references():
            referenced_by[ref].add(asset.bom_ref or asset.name)
            if ref not in bom.by_ref:
                bom.warnings.append(
                    f"{asset.bom_ref or asset.name}: unresolved reference {ref!r}"
                )

    for asset in bom.assets:
        ref = asset.bom_ref
        if not ref:
            continue
        direct = used_by.get(ref, set())
        asset.provided_by = sorted(provided_by.get(ref, set()))
        asset.used_by = sorted(direct | referenced_by.get(ref, set()))
        if asset.used_by:
            asset.usage = USAGE_USED
        elif asset.provided_by:
            asset.usage = USAGE_IMPLEMENTED


def _resolve_related_material(bom: ParsedBOM) -> None:
    for material in bom.of_type(ASSET_RELATED_MATERIAL):
        algorithm = bom.resolve(material.algorithm_ref)
        cats: FrozenSet[str] = frozenset()
        if algorithm is not None:
            cats = algorithm.categories
            material.subject = algorithm.subject
            if (
                material.size
                and algorithm.asset_type == ASSET_ALGORITHM
                and asymmetric_family(algorithm.subject) in ("RSA", "DH", "DSA")
            ):
                if algorithm.key_size is None or material.size < algorithm.key_size:
                    algorithm.key_size = material.size
        if material.state == "compromised":
            cats = _merge_categories(cats, {BROKEN})
        material.categories = cats


def _key_info(bom: ParsedBOM, ref: Optional[str]):
    """Resolve a key reference to (algorithm name, categories, size, curve bits)."""
    target = bom.resolve(ref)
    if target is None:
        return None, frozenset(), None, None
    size = target.size if target.asset_type == ASSET_RELATED_MATERIAL else target.key_size
    if target.asset_type == ASSET_RELATED_MATERIAL:
        algorithm = bom.resolve(target.algorithm_ref)
        if algorithm is None:
            return None, frozenset(), size, None
        # algorithm strength only; a compromised key is reported on the key itself
        return algorithm.subject, algorithm.categories, size or algorithm.key_size, algorithm.curve_size
    return target.subject, target.categories, size, target.curve_size


def _resolve_certificates(bom: ParsedBOM) -> None:
    for cert in bom.of_type(ASSET_CERTIFICATE):
        sig = bom.resolve(cert.signature_algorithm_ref)
        if sig is not None:
            cert.signature_algorithm = sig.subject
            cert.signature_categories = sig.categories
        name, cats, size, curve = _key_info(bom, cert.subject_public_key_ref)
        cert.public_key_algorithm = name
        cert.public_key_categories = cats
        cert.key_size = size
        cert.curve_size = curve
        cert.subject = name or cert.signature_algorithm or cert.name
        cert.categories = _merge_categories(cert.signature_categories, cert.public_key_categories)


def _resolve_protocols(bom: ParsedBOM) -> None:
    for proto in bom.of_type(ASSET_PROTOCOL):
        if not proto.is_tls:
            proto.categories = frozenset()
            continue
        if proto.tls_version is not None and proto.tls_version < (1, 2):
            proto.categories = frozenset({BROKEN, VULNERABLE})
        elif proto.has_pqc_group:
            proto.categories = frozenset({SAFE})
        else:
            proto.categories = frozenset({VULNERABLE})


def _detect_cbc_without_mac(bom: ParsedBOM) -> None:
    macs = [a for a in bom.assets if _is_mac_asset(a)]
    mac_locations = {o.location for a in macs for o in a.occurrences}
    for asset in bom.of_type(ASSET_ALGORITHM):
        if asset.mode != "cbc" or _MAC_IN_NAME.search(asset.subject):
            continue
        locations = {o.location for o in asset.occurrences}
        if locations:
            asset.cbc_without_mac = not (locations & mac_locations)
        else:
            asset.cbc_without_mac = not macs


def unclassified_label() -> str:  # pragma: no cover - convenience re-export
    return UNCLASSIFIED
