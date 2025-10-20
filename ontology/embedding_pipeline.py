"""
Embedding pipeline utilities used by the backfill scheduler.

This module provides a thin orchestration layer that:
1. Fetches findings that still require embeddings.
2. Generates embedding vectors via the semantic engine.
3. Persists the vectors (and associated metadata) back to Neo4j.

The implementation deliberately keeps the orchestration self-contained so the
Celery task can be exercised in tests without pulling in the heavy semantic
model.  The semantic engine dependency is loaded lazily and can be replaced
with a stub for unit tests.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from django.utils import timezone

from ontology.embedding_versions import get_latest_version, require_supported
from ontology.graph_service import SecurityGraphService

logger = logging.getLogger(__name__)


class EmbeddingPipelineError(RuntimeError):
    """Raised when the embedding pipeline cannot be executed."""


@dataclass
class EmbeddingResult:
    finding_id: str
    status: str
    reason: Optional[str] = None


class SemanticEngineAdapter:
    """
    Adapter for the SemanticEngine used in Project Pioneer.

    The adapter keeps the dependency optional so tests can inject a lightweight
    stub.  When the real engine is available we re-use its preprocessing logic
    to ensure parity between live ingestion and backfill.
    """

    def __init__(self, engine: Optional[Any] = None):
        if engine is not None:
            self._engine = engine
        else:
            try:
                # Import lazily to avoid making Project Pioneer a hard dependency
                from ingestion.semantic_engine import SemanticEngine  # type: ignore
            except ImportError as exc:  # pragma: no cover - exercised in integration env
                raise EmbeddingPipelineError(
                    "Semantic engine is not available. "
                    "Ensure Project Pioneer is installed or inject a stub."
                ) from exc
            self._engine = SemanticEngine.get_instance()

    def generate_embedding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Generate embedding metadata for a finding dict."""
        payload = self._build_payload(finding)
        text = self._engine.preprocess_for_embedding(payload)
        return self._engine.generate_embedding(text)

    @staticmethod
    def _build_payload(finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Convert a graph finding into the structure expected by the semantic engine.

        The ingestion pipeline already stores richer descriptions in Pioneer, but
        the graph only retains a subset.  We reconstruct a concise description so
        the embedding reflects the most relevant context available.
        """
        taxonomy = finding.get("taxonomy") or {}
        taxonomy_fragments = []
        if taxonomy.get("cwe"):
            taxonomy_fragments.append(f"CWE: {taxonomy['cwe']}")
        if taxonomy.get("cve"):
            taxonomy_fragments.append(f"CVE: {taxonomy['cve']}")
        if taxonomy.get("owasp"):
            taxonomy_fragments.append(f"OWASP: {taxonomy['owasp']}")

        description_parts = []
        if taxonomy_fragments:
            description_parts.append(", ".join(sorted(taxonomy_fragments)))
        if finding.get("severity"):
            description_parts.append(f"Severity: {finding['severity']}")
        if finding.get("status"):
            description_parts.append(f"Status: {finding['status']}")
        if finding.get("env"):
            description_parts.append(f"Environment: {finding['env']}")

        # Preserve any existing description property if Neo4j already has one.
        if finding.get("description"):
            description_parts.append(finding["description"])
        elif finding.get("summary"):
            description_parts.append(finding["summary"])

        description = ". ".join(part for part in description_parts if part)

        snippet_parts = []
        if finding.get("file"):
            location = finding["file"]
            if finding.get("line"):
                location = f"{location}:{finding['line']}"
            snippet_parts.append(location)
        if finding.get("endpoint"):
            endpoint = finding["endpoint"]
            method = finding.get("method") or "GET"
            snippet_parts.append(f"{method.upper()} {endpoint}")
        if finding.get("component_purl"):
            snippet_parts.append(finding["component_purl"])

        snippet = " | ".join(snippet_parts)

        return {
            "title": finding.get("title", ""),
            "description": description,
            "location": {"snippet": snippet},
            "tenant": {"id": finding.get("tenant_id")},
        }


class EmbeddingBackfillPipeline:
    """
    Orchestrates backfill work for a batch of findings.

    Usage:
        pipeline = EmbeddingBackfillPipeline(graph_service)
        summary = pipeline.process(findings)
    """

    def __init__(
        self,
        graph_service: Optional[SecurityGraphService] = None,
        engine_adapter: Optional[SemanticEngineAdapter] = None,
        target_version: Optional[str] = None,
    ):
        self.graph = graph_service or SecurityGraphService()
        self.adapter = engine_adapter or SemanticEngineAdapter()
        self.version = target_version or get_latest_version()
        require_supported(self.version)

    def process(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate embeddings for each finding and persist them to Neo4j."""
        processed = 0
        metadata_only = 0
        skipped = 0
        errors: List[Dict[str, str]] = []

        for finding in findings:
            finding_id = str(finding.get("id"))
            tenant_id = finding.get("tenant_id")

            try:
                embedding_meta = self.adapter.generate_embedding(finding)

                # Force the target version in case the underlying engine was upgraded.
                embedding_meta["embedding_version"] = self.version

                result = self.graph.upsert_finding_with_embedding(
                    tenant_id,
                    finding,
                    embedding_meta.get("embedding"),
                    embedding_meta,
                )

                status = result.get("status")
                if status == "metadata_only":
                    metadata_only += 1
                elif status == "skipped":
                    skipped += 1
                else:
                    processed += 1

            except Exception as exc:  # pragma: no cover - defensive logging
                logger.warning(
                    "Failed to backfill embedding",
                    extra={
                        "finding_id": finding_id,
                        "tenant_id": str(tenant_id),
                        "error": str(exc),
                    },
                )
                errors.append({"finding_id": finding_id, "error": str(exc)})

        return {
            "processed": processed,
            "metadata_only": metadata_only,
            "skipped": skipped,
            "errors": errors,
            "completed_at": timezone.now().isoformat(),
        }
