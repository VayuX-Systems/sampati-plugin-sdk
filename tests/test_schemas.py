"""Tests for frozen v1 schemas and JSON Schema drift protection."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from sampati_sdk import (
    ConfigField,
    ConfigFieldType,
    ControlDefinition,
    EvidenceRecord,
    PluginManifest,
    PluginType,
    RuleClause,
    RuleEngine,
    RuleSpec,
)
from sampati_sdk.schemas.export_json_schema import export_schemas


def test_platform_manifest_validation() -> None:
    manifest = PluginManifest(
        id="acme.cloud",
        name="ACME Cloud",
        version="0.1.0",
        plugin_type=PluginType.PLATFORM,
        entrypoint="acme_cloud:create_plugin",
        description="Read-only evidence collector for ACME Cloud.",
        provides_evidence_types=["acme.mfa_status"],
        config_schema=[
            ConfigField(name="api_key", label="API Key", type=ConfigFieldType.SECRET, required=True)
        ],
    )
    assert manifest.config_schema[0].secret is True


def test_secret_field_cannot_have_default() -> None:
    with pytest.raises(ValidationError):
        ConfigField(
            name="api_key",
            label="API Key",
            type=ConfigFieldType.SECRET,
            default="should-fail",
        )


def test_platform_manifest_requires_evidence_types() -> None:
    with pytest.raises(ValidationError):
        PluginManifest(
            id="acme.empty",
            name="Empty",
            version="0.1.0",
            plugin_type=PluginType.PLATFORM,
            entrypoint="acme:create_plugin",
            description="Missing evidence types.",
        )


def test_evidence_hash_is_deterministic() -> None:
    r1 = EvidenceRecord(
        evidence_type="ref.identity_mfa",
        resource_id="u1",
        resource_name="User 1",
        source_plugin_id="ref.mock_platform",
        raw={"b": 2, "a": 1},
        normalized={"mfa_enabled": True},
    ).with_computed_hash()
    r2 = EvidenceRecord(
        evidence_type="ref.identity_mfa",
        resource_id="u1",
        resource_name="User 1",
        source_plugin_id="ref.mock_platform",
        raw={"a": 1, "b": 2},
        normalized={"mfa_enabled": True},
    ).with_computed_hash()
    assert r1.content_hash == r2.content_hash
    assert r1.content_hash is not None and len(r1.content_hash) == 64


def test_control_rejects_invalid_rule_op() -> None:
    with pytest.raises(ValidationError):
        RuleClause(field="mfa_enabled", op="drop_table", value=True)


def test_manual_control_requires_manual_metadata() -> None:
    with pytest.raises(ValidationError):
        ControlDefinition(
            control_id="MAN-001",
            framework="TEST",
            framework_version="1.0",
            title="Manual control",
            description="Must include manual_evidence block.",
            rule=RuleSpec(engine=RuleEngine.MANUAL),
            remediation="Upload policy document.",
        )


def test_exported_schemas_match_disk_if_present() -> None:
    schema_dir = Path(__file__).resolve().parents[1] / "schemas"
    if schema_dir.exists() and any(schema_dir.glob("*.json")):
        drifted = export_schemas(schema_dir, check=True)
        assert drifted == [], f"Schema drift found: {drifted}"
