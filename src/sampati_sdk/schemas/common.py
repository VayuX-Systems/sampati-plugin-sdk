"""Common enums and base types shared across Sampati v1 schemas."""

from __future__ import annotations

from enum import StrEnum


class EvaluationStatus(StrEnum):
    """Deterministic control evaluation result."""

    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    """Control or finding severity level."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CollectionStatus(StrEnum):
    """Status reported by a platform plugin for an evidence record or run."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    ERROR = "error"


class PluginType(StrEnum):
    """Plugin organ type."""

    PLATFORM = "platform"
    COMPLIANCE = "compliance"


class RuleEngine(StrEnum):
    """Supported deterministic rule evaluators."""

    YAML = "yaml"
    PYTHON = "python"
    MANUAL = "manual"


class ConfigFieldType(StrEnum):
    """Field types rendered dynamically by the Sampati dashboard."""

    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"
    SELECT = "select"
    SECRET = "secret"  # noqa: S105
    URL = "url"
    TEXTAREA = "textarea"
