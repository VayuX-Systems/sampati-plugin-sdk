"""Frozen v1 Control Definition and Rule schemas."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sampati_sdk.constants import CONTROL_SCHEMA_VERSION
from sampati_sdk.schemas.common import EvaluationStatus, RuleEngine, Severity
from sampati_sdk.schemas.evidence import EVIDENCE_TYPE_RE

CONTROL_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9._-]{1,63}$")

SUPPORTED_RULE_OPS = frozenset(
    {
        "equals",
        "not_equals",
        "in",
        "not_in",
        "exists",
        "gt",
        "gte",
        "lt",
        "lte",
        "regex",
        "contains",
        "len_gte",
        "len_lte",
    }
)


class LegalCitation(BaseModel):
    """Clause reference and review metadata backing a compliance control."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(..., min_length=1, max_length=200)
    clause: str = Field(..., min_length=1, max_length=120)
    excerpt: str = Field(default="", max_length=2000)
    url: str | None = Field(default=None, max_length=500)
    reviewed_by: str | None = Field(default=None, max_length=120)
    reviewed_at: str | None = Field(default=None, max_length=64)


class RuleClause(BaseModel):
    """Single deterministic assertion over a normalized evidence payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(..., min_length=1, max_length=200)
    op: str = Field(..., max_length=32)
    value: Any = None
    description: str | None = Field(default=None, max_length=300)

    @field_validator("op")
    @classmethod
    def _validate_op(cls, value: str) -> str:
        if value not in SUPPORTED_RULE_OPS:
            raise ValueError(
                f"Unsupported rule op '{value}'. Supported: {sorted(SUPPORTED_RULE_OPS)}"
            )
        return value


class RuleSpec(BaseModel):
    """Rule definition executed by the deterministic rule evaluator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    engine: RuleEngine
    # Declarative YAML rule body:
    all_of: list[RuleClause] = Field(default_factory=list)
    any_of: list[RuleClause] = Field(default_factory=list)
    none_of: list[RuleClause] = Field(default_factory=list)
    # Optional quantification when multiple evidence records exist for a type:
    # "all" -> every matching record must pass; "any" -> at least one must pass
    quantifier: str = Field(default="all", pattern=r"^(all|any)$")
    # Python check function identifier (registered by the owning CompliancePlugin):
    check_function: str | None = Field(default=None, max_length=128)
    # Optional thresholds or parameters passed to the check function:
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_rule_body(self) -> RuleSpec:
        if self.engine == RuleEngine.YAML:
            if not (self.all_of or self.any_of or self.none_of):
                raise ValueError(
                    "YAML rules must define at least one of 'all_of', 'any_of', or 'none_of'"
                )
        elif self.engine == RuleEngine.PYTHON and not self.check_function:
            raise ValueError("Python rules must specify 'check_function'")
        return self


class ManualEvidenceSpec(BaseModel):
    """Metadata describing policy/document uploads accepted for manual-evidence controls."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted_types: list[str] = Field(default_factory=lambda: ["pdf", "md", "docx", "txt"])
    guidance: str = Field(..., min_length=5, max_length=1000)
    review_interval_days: int = Field(default=365, ge=1, le=3650)


class ControlDefinition(BaseModel):
    """Canonical v1 compliance control definition loaded from a compliance plugin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(default=CONTROL_SCHEMA_VERSION, frozen=True)
    control_id: str = Field(..., max_length=64)
    framework: str = Field(..., min_length=2, max_length=64)
    framework_version: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)
    category: str = Field(default="general", max_length=100)
    severity: Severity = Field(default=Severity.MEDIUM)
    requires: list[str] = Field(default_factory=list)
    max_evidence_age_hours: int = Field(default=168, ge=1, le=8760)
    rule: RuleSpec
    manual_evidence: ManualEvidenceSpec | None = None
    citations: list[LegalCitation] = Field(default_factory=list)
    remediation: str = Field(..., min_length=5, max_length=3000)
    owner_role_hint: str = Field(default="admin", max_length=64)

    @field_validator("control_id")
    @classmethod
    def _validate_control_id(cls, value: str) -> str:
        if not CONTROL_ID_RE.match(value):
            raise ValueError("control_id must match ^[A-Z0-9][A-Z0-9._-]{1,63}$ (e.g. 'REF-001')")
        return value

    @field_validator("requires")
    @classmethod
    def _validate_requires(cls, values: list[str]) -> list[str]:
        for item in values:
            if not EVIDENCE_TYPE_RE.match(item):
                raise ValueError(f"Invalid required evidence_type '{item}'")
        return values

    @field_validator("schema_version")
    @classmethod
    def _validate_schema_version(cls, value: str) -> str:
        if value != CONTROL_SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported control schema_version '{value}'; expected '{CONTROL_SCHEMA_VERSION}'"
            )
        return value

    @model_validator(mode="after")
    def _validate_manual_vs_automated(self) -> ControlDefinition:
        if self.rule.engine == RuleEngine.MANUAL:
            if self.manual_evidence is None:
                raise ValueError("Manual controls must declare manual_evidence metadata")
        elif not self.requires:
            raise ValueError("Automated controls must declare at least one required evidence type")
        return self


class CheckResult(BaseModel):
    """Result emitted by evaluating one control for a resource or entity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str
    resource_id: str
    status: EvaluationStatus
    reason: str = Field(..., min_length=1, max_length=2000)
    evidence_ids: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
