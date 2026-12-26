"""Frozen v1 Evidence Record schema."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sampati_sdk.constants import EVIDENCE_SCHEMA_VERSION
from sampati_sdk.schemas.common import CollectionStatus

EVIDENCE_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*$")


def compute_evidence_hash(
    evidence_type: str,
    resource_id: str,
    source_plugin_id: str,
    collection_status: str,
    raw: dict[str, Any],
    normalized: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 digest for canonical evidence content."""
    canonical = json.dumps(
        {
            "evidence_type": evidence_type,
            "resource_id": resource_id,
            "source_plugin_id": source_plugin_id,
            "collection_status": collection_status,
            "raw": raw,
            "normalized": normalized,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EvidenceRecord(BaseModel):
    """Common v1 evidence record emitted by platform plugins and normalized by core."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(default=EVIDENCE_SCHEMA_VERSION, frozen=True)
    evidence_type: str = Field(..., max_length=128)
    resource_id: str = Field(..., min_length=1, max_length=256)
    resource_name: str = Field(..., min_length=1, max_length=256)
    source_plugin_id: str = Field(..., min_length=1, max_length=128)
    collection_status: CollectionStatus = Field(default=CollectionStatus.COMPLETE)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw: dict[str, Any] = Field(default_factory=dict)
    normalized: dict[str, Any] = Field(default_factory=dict)
    collection_error: str | None = Field(default=None, max_length=1000)
    content_hash: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("evidence_type")
    @classmethod
    def _validate_evidence_type(cls, value: str) -> str:
        if not EVIDENCE_TYPE_RE.match(value):
            raise ValueError(
                "evidence_type must be dot-separated snake_case (e.g. 'iam.mfa_status')"
            )
        return value

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value != EVIDENCE_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported evidence schema_version '{value}'; "
                f"expected '{EVIDENCE_SCHEMA_VERSION}'"
            )
        return value

    @field_validator("collected_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def with_computed_hash(self) -> EvidenceRecord:
        """Return a copy with content_hash populated deterministically."""
        digest = compute_evidence_hash(
            evidence_type=self.evidence_type,
            resource_id=self.resource_id,
            source_plugin_id=self.source_plugin_id,
            collection_status=self.collection_status.value,
            raw=self.raw,
            normalized=self.normalized,
        )
        return self.model_copy(update={"content_hash": digest})


class EvidenceBatch(BaseModel):
    """Collection result returned by a platform plugin run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: CollectionStatus = Field(default=CollectionStatus.COMPLETE)
    records: list[EvidenceRecord] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    next_cursor: str | None = None
