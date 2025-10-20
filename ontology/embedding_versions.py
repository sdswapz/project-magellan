"""
Embedding version compatibility management.

Provides a central source of truth for which embedding models Magellan
supports, how they relate to previous versions, and whether they are
deprecated.  This allows us to upgrade the embedding model while keeping
cross-version similarity search working during migrations.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class EmbeddingVersionInfo:
    compatible_with: List[str]
    deprecated: bool = False
    search_bias: float = 0.0  # Positive values boost, negative penalise older versions.


# Central compatibility matrix.  Keep newest versions first so that helper
# functions default to the latest model.
EMBEDDING_VERSION_COMPATIBILITY: Dict[str, EmbeddingVersionInfo] = {
    "st/all-MiniLM-L12-v2@sha256:f39a72b1c0ffee4": EmbeddingVersionInfo(
        compatible_with=["st/all-MiniLM-L6-v2@sha256:abc123"],
        deprecated=False,
        search_bias=0.03,
    ),
    "st/all-MiniLM-L6-v2@sha256:abc123": EmbeddingVersionInfo(
        compatible_with=["st/all-MiniLM-L6-v1@sha256:xyz789"],
        deprecated=True,
        search_bias=-0.01,  # Slight penalty so L12 surfaces first.
    ),
    "st/all-MiniLM-L6-v1@sha256:xyz789": EmbeddingVersionInfo(
        compatible_with=[],
        deprecated=True,
        search_bias=-0.03,
    ),
}


class UnsupportedEmbeddingVersion(ValueError):
    """Raised when an embedding model is unknown to the compatibility matrix."""


def is_supported(version: str) -> bool:
    return version in EMBEDDING_VERSION_COMPATIBILITY


def require_supported(version: str) -> None:
    """Validate that a version is supported, raising if not."""
    if not is_supported(version):
        raise UnsupportedEmbeddingVersion(f"Embedding version '{version}' is not supported")


def get_version_info(version: str) -> EmbeddingVersionInfo:
    require_supported(version)
    return EMBEDDING_VERSION_COMPATIBILITY[version]


def get_search_versions(version: str) -> List[str]:
    """
    Return the set of embedding versions that should be searched when a query
    uses the given model.  Includes the model itself plus any explicitly
    compatible predecessors.
    """
    info = get_version_info(version)
    return [version] + info.compatible_with


def get_search_bias(version: str) -> float:
    """Return the bias applied to similarity scores for a given version."""
    if version in EMBEDDING_VERSION_COMPATIBILITY:
        return EMBEDDING_VERSION_COMPATIBILITY[version].search_bias
    # Neutral bias for unknown versions (the caller can decide how to handle).
    return 0.0


def get_latest_version() -> str:
    """Return the highest priority embedding version."""
    # Newest entries should be positioned first when defining the matrix.
    return next(iter(EMBEDDING_VERSION_COMPATIBILITY.keys()))
