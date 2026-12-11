"""Core diff engine for CycloneDX 1.6 Cryptography Bills of Materials (CBOM).

The engine is intentionally dependency-free (stdlib only). It

1. loads two CycloneDX JSON documents,
2. extracts the cryptographic assets from each of them,
3. reduces every asset to a stable fingerprint
   ``(algorithm_name_normalized, primitive, location_or_bom_ref)``,
4. classifies every algorithm by post-quantum readiness and
5. computes a set-based diff between baseline and current.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Optional, Tuple, Union

__all__ = [
    "BROKEN",
    "VULNERABLE",
    "SAFE",
    "UNCLASSIFIED",
    "CBOMError",
    "CRYPTO_ASSET_TYPES",
    "CryptoAsset",
    "DiffResult",
    "Fingerprint",
    "classify",
    "diff_boms",
    "diff_files",
    "extract_assets",
    "load_cbom",
    "normalize_algorithm_name",
    "primary_category",
    "select_crypto_components",
    "spec_version_warning",
]

# --------------------------------------------------------------------------- #
# Categories
# --------------------------------------------------------------------------- #

BROKEN = "broken_legacy"
VULNERABLE = "quantum_vulnerable"
SAFE = "pqc_or_symmetric_safe"
UNCLASSIFIED = "unclassified"

Fingerprint = Tuple[str, str, str]
PathLike = Union[str, Path]


class CBOMError(Exception):
    """Raised when a CBOM cannot be read, parsed or is structurally invalid."""


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #

_SEPARATORS = re.compile(r"[\s_]+")
_MULTI_DASH = re.compile(r"-{2,}")


def normalize_algorithm_name(name: str) -> str:
    """Return a canonical, upper-case spelling of an algorithm name.

    Whitespace and underscores become dashes, repeated dashes collapse and
    leading/trailing dashes are stripped: ``" aes_256 gcm "`` -> ``"AES-256-GCM"``.
    """
    normalized = _SEPARATORS.sub("-", str(name).strip().upper())
    normalized = _MULTI_DASH.sub("-", normalized)
    return normalized.strip("-")


# --------------------------------------------------------------------------- #
# Classification rules (applied to the normalised, upper-case name)
# --------------------------------------------------------------------------- #


def _rx(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern)


# Post-quantum algorithms. Their presence also marks X25519/Ed25519 (and the
# 448-bit siblings) as part of a PQC hybrid, e.g. "X25519MLKEM768".
_PQC_PATTERNS = [
    _rx(r"ML-?KEM"),
    _rx(r"KYBER"),
    _rx(r"ML-?DSA"),
    _rx(r"DILITHIUM"),
    _rx(r"SLH-?DSA"),
    _rx(r"SPHINCS"),
    _rx(r"(?<![A-Z])HQC"),
    _rx(r"MCELIECE"),
    _rx(r"FRODO-?KEM"),
    # stateful hash-based signatures (NIST SP 800-208, allowed by CNSA 2.0)
    _rx(r"(?<![A-Z])(?:XMSS(?:-?MT)?|LMS|HSS)(?![A-Z])"),
]

# Strong symmetric primitives and hash functions.
_SYMMETRIC_SAFE_PATTERNS = [
    _rx(r"AES-?256"),
    _rx(r"CHACHA20"),
    _rx(r"SHA-?(?:2-?)?(?:256|384|512)"),
    _rx(r"SHA-?3(?![0-9])"),
    _rx(r"SHAKE"),
    _rx(r"BLAKE-?[23]"),
]

# Legacy primitives that are broken today, independent of quantum computers.
_PAT_MD5 = _rx(r"MD5")
_PAT_SHA1 = _rx(r"SHA-?1(?![0-9])")
_PAT_3DES = _rx(r"3DES|TDES|TDEA|TRIPLE-?DES|DES-?EDE")
_PAT_DES = _rx(r"(?<![0-9A-Z])DES(?![A-Z])")
_PAT_RC4 = _rx(r"RC4|ARCFOUR")
_PAT_RSA_SIZE = _rx(r"RSA-?(\d+)")

# Classical public-key algorithms broken by Shor's algorithm.
_PAT_RSA = _rx(r"RSA")
_PAT_ECDSA = _rx(r"ECDSA")
_PAT_ECDH = _rx(r"ECDH")
_PAT_DSA = _rx(r"(?<!ML-)(?<!ML)(?<!SLH-)(?<!SLH)(?<!EC)(?<!ED)DSA")
_PAT_DH = _rx(r"(?<![A-Z])(?:FF)?DHE?(?![A-Z])|DIFFIE")
_PAT_HYBRID_ELIGIBLE = _rx(r"X25519|ED25519|X448|ED448")
_PAT_EDDSA = _rx(r"EDDSA")

# The highest RSA modulus size that is considered broken.
RSA_BROKEN_MAX_BITS = 1024


def _has_pqc(subject: str) -> bool:
    return any(p.search(subject) for p in _PQC_PATTERNS)


def _rsa_is_weak(subject: str) -> bool:
    for match in _PAT_RSA_SIZE.finditer(subject):
        if int(match.group(1)) <= RSA_BROKEN_MAX_BITS:
            return True
    return False


def _classification_subject(name: str, parameter_set: Optional[str] = None) -> str:
    """Combine name and CycloneDX ``parameterSetIdentifier`` (e.g. ``RSA`` + ``1024``)."""
    subject = normalize_algorithm_name(name)
    if parameter_set:
        param = normalize_algorithm_name(parameter_set)
        if param and param not in subject:
            subject = f"{subject}-{param}"
    return subject


def classify(name: str, parameter_set: Optional[str] = None) -> FrozenSet[str]:
    """Classify an algorithm by PQC readiness.

    Returns a (possibly empty) frozenset of category labels. An algorithm can
    be both :data:`BROKEN` and :data:`VULNERABLE` (e.g. MD5, SHA-1, 3DES, RC4,
    RSA-1024). :data:`SAFE` is only returned when the algorithm is neither
    broken nor quantum-vulnerable. An empty set means "unclassified".

    The rules are strict:

    * ``quantum_vulnerable``: RSA, ECDSA, ECDH, DSA, DH, Ed25519/X25519 (and
      EdDSA, Ed448/X448) unless combined with a PQC algorithm in a hybrid,
      SHA-1, MD5, 3DES, RC4.
    * ``broken_legacy``: MD5, SHA-1, DES, 3DES, RC4, RSA with <= 1024 bits.
    * ``pqc_or_symmetric_safe``: ML-KEM/Kyber, ML-DSA/Dilithium,
      SLH-DSA/SPHINCS+, HQC, Classic McEliece, AES-256, ChaCha20,
      SHA-256/384/512, SHA-3, BLAKE2, BLAKE3.

    Only X25519/Ed25519-style hybrids are exempted. A combination such as
    ``ECDH+ML-KEM`` stays quantum-vulnerable.
    """
    subject = _classification_subject(name, parameter_set)
    categories = set()

    # broken_legacy
    if (
        _PAT_MD5.search(subject)
        or _PAT_SHA1.search(subject)
        or _PAT_DES.search(subject)
        or _PAT_3DES.search(subject)
        or _PAT_RC4.search(subject)
        or _rsa_is_weak(subject)
    ):
        categories.add(BROKEN)

    # quantum_vulnerable
    pqc = _has_pqc(subject)
    classical = (
        _PAT_RSA.search(subject)
        or _PAT_ECDSA.search(subject)
        or _PAT_ECDH.search(subject)
        or _PAT_DSA.search(subject)
        or _PAT_DH.search(subject)
        or _PAT_EDDSA.search(subject)
    )
    legacy_vulnerable = (
        _PAT_SHA1.search(subject)
        or _PAT_MD5.search(subject)
        or _PAT_3DES.search(subject)
        or _PAT_RC4.search(subject)
    )
    curve25519_family = _PAT_HYBRID_ELIGIBLE.search(subject) and not pqc
    if classical or legacy_vulnerable or curve25519_family:
        categories.add(VULNERABLE)

    # pqc_or_symmetric_safe (never together with broken/vulnerable)
    if not categories and (
        pqc or any(p.search(subject) for p in _SYMMETRIC_SAFE_PATTERNS)
    ):
        categories.add(SAFE)

    return frozenset(categories)


def primary_category(categories: Iterable[str]) -> str:
    """Return the most severe category: broken > vulnerable > safe > unclassified."""
    cats = set(categories)
    for label in (BROKEN, VULNERABLE, SAFE):
        if label in cats:
            return label
    return UNCLASSIFIED


# --------------------------------------------------------------------------- #
# Loading and extraction
# --------------------------------------------------------------------------- #


def load_cbom(path: PathLike) -> Dict[str, Any]:
    """Load and minimally validate a CycloneDX JSON document.

    Raises :class:`CBOMError` for missing/unreadable files, invalid JSON and
    documents that are not a CycloneDX JSON object.
    """
    p = Path(path)
    try:
        with p.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise CBOMError(f"file not found: {p}") from exc
    except IsADirectoryError as exc:
        raise CBOMError(f"not a file: {p}") from exc
    except json.JSONDecodeError as exc:
        raise CBOMError(
            f"invalid JSON in {p}: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    except UnicodeDecodeError as exc:
        raise CBOMError(f"{p} is not UTF-8 encoded text") from exc
    except OSError as exc:
        raise CBOMError(f"cannot read {p}: {exc.strerror or exc}") from exc

    if not isinstance(data, dict):
        raise CBOMError(f"{p}: top-level JSON value must be an object")
    bom_format = data.get("bomFormat")
    if bom_format is not None and bom_format != "CycloneDX":
        raise CBOMError(f"{p}: bomFormat must be 'CycloneDX', got {bom_format!r}")
    components = data.get("components", [])
    if not isinstance(components, list):
        raise CBOMError(f"{p}: 'components' must be an array")
    return data


def spec_version_warning(bom: Dict[str, Any]) -> Optional[str]:
    """Return a warning if the document does not declare CycloneDX >= 1.6."""
    version = bom.get("specVersion")
    if version is None:
        return "specVersion is missing; assuming CycloneDX 1.6"
    try:
        major, minor = (int(x) for x in str(version).split(".")[:2])
    except ValueError:
        return f"unrecognised specVersion {version!r}"
    if (major, minor) < (1, 6):
        return (
            f"specVersion {version} predates CycloneDX 1.6; "
            "cryptographic assets may be incomplete"
        )
    return None


def _iter_components(components: Any) -> Iterator[Dict[str, Any]]:
    """Yield all components depth-first, including nested ``components``."""
    if not isinstance(components, list):
        return
    for comp in components:
        if not isinstance(comp, dict):
            continue
        yield comp
        yield from _iter_components(comp.get("components"))


#: Component types that mark a cryptographic asset. ``cryptographic-asset`` is
#: the CycloneDX 1.6/1.7 value; ``crypto-asset`` is emitted by some generators.
CRYPTO_ASSET_TYPES = frozenset({"cryptographic-asset", "crypto-asset"})


def select_crypto_components(bom: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Select the cryptographic components of a BOM.

    Components with ``type == "cryptographic-asset"`` (or the non-standard
    ``crypto-asset``) are used. If there are none, every component carrying a
    ``cryptoProperties`` object is used.
    """
    all_components = list(_iter_components(bom.get("components", [])))
    typed = [c for c in all_components if c.get("type") in CRYPTO_ASSET_TYPES]
    if typed:
        return typed
    return [c for c in all_components if isinstance(c.get("cryptoProperties"), dict)]


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _locations(component: Dict[str, Any]) -> List[str]:
    occurrences = _as_dict(component.get("evidence")).get("occurrences")
    if not isinstance(occurrences, list):
        return []
    found = {
        str(occ["location"]).strip()
        for occ in occurrences
        if isinstance(occ, dict) and occ.get("location")
    }
    return sorted(loc for loc in found if loc)


@dataclass(frozen=True)
class CryptoAsset:
    """A cryptographic asset reduced to what the diff needs."""

    name: str
    primitive: str
    location: str
    bom_ref: Optional[str]
    categories: FrozenSet[str] = field(default_factory=frozenset)
    raw_name: str = ""

    @property
    def fingerprint(self) -> Fingerprint:
        return (self.name, self.primitive, self.location)

    @property
    def category(self) -> str:
        return primary_category(self.categories)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "raw_name": self.raw_name,
            "primitive": self.primitive,
            "location": self.location,
            "bom_ref": self.bom_ref,
            "category": self.category,
            "categories": sorted(self.categories),
        }


def asset_from_component(component: Dict[str, Any]) -> CryptoAsset:
    """Build a :class:`CryptoAsset` from a single CycloneDX component."""
    crypto = _as_dict(component.get("cryptoProperties"))
    algo = _as_dict(crypto.get("algorithmProperties"))

    raw_name = component.get("name") or crypto.get("oid") or "UNKNOWN"
    raw_name = str(raw_name)
    name = normalize_algorithm_name(raw_name) or "UNKNOWN"

    primitive = algo.get("primitive") or crypto.get("assetType") or "unknown"
    primitive = str(primitive).strip().lower() or "unknown"

    bom_ref = component.get("bom-ref")
    bom_ref = str(bom_ref) if bom_ref is not None else None
    locations = _locations(component)
    location = ";".join(locations) if locations else (bom_ref or "")

    parameter_set = algo.get("parameterSetIdentifier")
    categories = classify(raw_name, str(parameter_set) if parameter_set else None)

    return CryptoAsset(
        name=name,
        primitive=primitive,
        location=location,
        bom_ref=bom_ref,
        categories=categories,
        raw_name=raw_name,
    )


def extract_assets(bom: Dict[str, Any]) -> Dict[Fingerprint, CryptoAsset]:
    """Extract all crypto assets of a BOM keyed by their fingerprint.

    Duplicate fingerprints are collapsed; the first occurrence wins.
    """
    assets: Dict[Fingerprint, CryptoAsset] = {}
    for component in select_crypto_components(bom):
        asset = asset_from_component(component)
        assets.setdefault(asset.fingerprint, asset)
    return assets


# --------------------------------------------------------------------------- #
# Diff
# --------------------------------------------------------------------------- #


def _sorted(assets: Iterable[CryptoAsset]) -> List[CryptoAsset]:
    return sorted(assets, key=lambda a: a.fingerprint)


@dataclass
class DiffResult:
    """The outcome of comparing a baseline CBOM with a current CBOM."""

    added_broken: List[CryptoAsset] = field(default_factory=list)
    added_vulnerable: List[CryptoAsset] = field(default_factory=list)
    added_safe: List[CryptoAsset] = field(default_factory=list)
    added_unclassified: List[CryptoAsset] = field(default_factory=list)
    removed_broken: List[CryptoAsset] = field(default_factory=list)
    removed_vulnerable: List[CryptoAsset] = field(default_factory=list)
    removed_safe: List[CryptoAsset] = field(default_factory=list)
    removed_unclassified: List[CryptoAsset] = field(default_factory=list)
    unchanged_count: int = 0
    baseline_count: int = 0
    current_count: int = 0

    LIST_FIELDS = (
        "added_broken",
        "added_vulnerable",
        "added_safe",
        "added_unclassified",
        "removed_broken",
        "removed_vulnerable",
        "removed_safe",
        "removed_unclassified",
    )

    @property
    def has_regression(self) -> bool:
        return bool(self.added_broken or self.added_vulnerable)

    def summary(self) -> Dict[str, int]:
        counts = {name: len(getattr(self, name)) for name in self.LIST_FIELDS}
        counts["unchanged_count"] = self.unchanged_count
        counts["baseline_count"] = self.baseline_count
        counts["current_count"] = self.current_count
        return counts

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {"summary": self.summary()}
        for name in self.LIST_FIELDS:
            data[name] = [a.to_dict() for a in getattr(self, name)]
        data["unchanged_count"] = self.unchanged_count
        return data


def diff_assets(
    baseline: Dict[Fingerprint, CryptoAsset], current: Dict[Fingerprint, CryptoAsset]
) -> DiffResult:
    """Diff two fingerprint -> asset maps.

    Assets that are both broken and vulnerable (e.g. MD5) appear in both the
    ``*_broken`` and the ``*_vulnerable`` lists.
    """
    added = _sorted(current[fp] for fp in current.keys() - baseline.keys())
    removed = _sorted(baseline[fp] for fp in baseline.keys() - current.keys())

    result = DiffResult(
        unchanged_count=len(baseline.keys() & current.keys()),
        baseline_count=len(baseline),
        current_count=len(current),
    )
    for prefix, assets in (("added", added), ("removed", removed)):
        for asset in assets:
            if BROKEN in asset.categories:
                getattr(result, f"{prefix}_broken").append(asset)
            if VULNERABLE in asset.categories:
                getattr(result, f"{prefix}_vulnerable").append(asset)
            if SAFE in asset.categories:
                getattr(result, f"{prefix}_safe").append(asset)
            if not asset.categories:
                getattr(result, f"{prefix}_unclassified").append(asset)
    return result


def diff_boms(baseline: Dict[str, Any], current: Dict[str, Any]) -> DiffResult:
    """Diff two already-loaded CycloneDX documents."""
    return diff_assets(extract_assets(baseline), extract_assets(current))


def diff_files(baseline_path: PathLike, current_path: PathLike) -> DiffResult:
    """Load two CBOM files and diff them."""
    return diff_boms(load_cbom(baseline_path), load_cbom(current_path))
