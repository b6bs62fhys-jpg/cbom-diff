"""cbom-diff: CBOM diff & policy engine for the post-quantum migration."""

__version__ = "0.2.0"

from .engine import (  # noqa: E402
    BROKEN,
    SAFE,
    UNCLASSIFIED,
    VULNERABLE,
    CBOMError,
    CryptoAsset,
    DiffResult,
    classify,
    diff_boms,
    diff_files,
    extract_assets,
    load_cbom,
    normalize_algorithm_name,
)

from .analysis import AnalysisReport, analyze  # noqa: E402
from .policies import Policy, PolicyError, get_policy  # noqa: E402
from .scoring import MoscaParams  # noqa: E402

__all__ = [
    "__version__",
    "AnalysisReport",
    "MoscaParams",
    "Policy",
    "PolicyError",
    "analyze",
    "get_policy",
    "BROKEN",
    "SAFE",
    "UNCLASSIFIED",
    "VULNERABLE",
    "CBOMError",
    "CryptoAsset",
    "DiffResult",
    "classify",
    "diff_boms",
    "diff_files",
    "extract_assets",
    "load_cbom",
    "normalize_algorithm_name",
]
