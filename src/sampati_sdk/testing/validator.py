"""Contract validators for plugin manifests, evidence batches, controls, and directories."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from pydantic import ValidationError

from sampati_sdk.base.compliance import load_controls_yaml
from sampati_sdk.schemas.common import PluginType, RuleEngine
from sampati_sdk.schemas.control import ControlDefinition
from sampati_sdk.schemas.evidence import EvidenceRecord
from sampati_sdk.schemas.export_json_schema import build_json_schemas
from sampati_sdk.schemas.manifest import PluginManifest
from sampati_sdk.security import find_secret_leaks


@dataclass
class ValidationReport:
    """Structured result emitted by SDK validation checks."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_error(self, message: str) -> None:
        self.valid = False
        self.errors.append(message)

    def add_warning(self, message: str) -> None:
        self.warnings.append(message)


def validate_manifest_dict(data: dict[str, Any]) -> tuple[PluginManifest | None, ValidationReport]:
    """Validate a raw manifest dictionary against both JSON Schema v1 and Pydantic."""
    report = ValidationReport(valid=True)
    schemas = build_json_schemas()
    try:
        jsonschema.validate(instance=data, schema=schemas["plugin-manifest.v1.schema.json"])
    except jsonschema.ValidationError as exc:
        report.add_error(f"JSON Schema error: {exc.message}")
        return None, report

    try:
        manifest = PluginManifest.model_validate(data)
    except ValidationError as exc:
        report.add_error(f"Manifest validation error: {exc}")
        return None, report

    for perm in manifest.permissions:
        if not perm.read_only:
            report.add_warning(
                f"Permission '{perm.scope}' is not read-only; least-privilege policy violated"
            )
    report.metadata["plugin_id"] = manifest.id
    report.metadata["plugin_type"] = manifest.plugin_type.value
    report.metadata["version"] = manifest.version
    return manifest, report


def validate_evidence_record(
    record: EvidenceRecord,
    *,
    known_secrets: tuple[str, ...] = (),
) -> ValidationReport:
    """Validate an EvidenceRecord against v1 schema and scan for leaked secrets."""
    report = ValidationReport(valid=True)
    payload = record.model_dump(mode="json")
    schemas = build_json_schemas()
    try:
        jsonschema.validate(instance=payload, schema=schemas["evidence-record.v1.schema.json"])
    except jsonschema.ValidationError as exc:
        report.add_error(f"Evidence schema error: {exc.message}")

    for leak in find_secret_leaks(record.raw, known_secrets=known_secrets, path="$.raw"):
        report.add_error(leak)
    for leak in find_secret_leaks(
        record.normalized, known_secrets=known_secrets, path="$.normalized"
    ):
        report.add_error(leak)
    return report


def validate_control(control: ControlDefinition) -> ValidationReport:
    """Validate a ControlDefinition against v1 schema."""
    report = ValidationReport(valid=True)
    payload = control.model_dump(mode="json")
    schemas = build_json_schemas()
    try:
        jsonschema.validate(instance=payload, schema=schemas["control-definition.v1.schema.json"])
    except jsonschema.ValidationError as exc:
        report.add_error(f"Control schema error: {exc.message}")

    if not control.citations:
        report.add_warning(f"Control {control.control_id} has no citations attached")
    if control.rule.engine == RuleEngine.PYTHON and not control.rule.check_function:
        report.add_error(f"Control {control.control_id} missing check_function")
    return report


def validate_plugin_directory(plugin_dir: Path) -> ValidationReport:
    """Validate a plugin directory containing manifest.yaml (and controls/ for compliance)."""
    manifest_path = plugin_dir / "manifest.yaml"
    if not manifest_path.exists():
        return ValidationReport(valid=False, errors=[f"Missing {manifest_path}"])

    try:
        raw_manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return ValidationReport(valid=False, errors=[f"Invalid YAML in manifest.yaml: {exc}"])

    if not isinstance(raw_manifest, dict):
        return ValidationReport(valid=False, errors=["manifest.yaml must be a YAML mapping"])

    manifest, report = validate_manifest_dict(raw_manifest)
    if manifest is None:
        return report

    if not (plugin_dir / "pyproject.toml").exists():
        report.add_error("Missing pyproject.toml in plugin directory")

    if manifest.plugin_type == PluginType.COMPLIANCE:
        controls_dir = plugin_dir / "controls"
        if not controls_dir.exists():
            report.add_error("Compliance plugin missing controls/ directory")
            return report
        yaml_files = sorted(list(controls_dir.glob("*.yaml")) + list(controls_dir.glob("*.yml")))
        if not yaml_files:
            report.add_error("Compliance plugin controls/ directory has no YAML files")
            return report
        seen_ids: set[str] = set()
        for yfile in yaml_files:
            try:
                controls = load_controls_yaml(yfile)
            except Exception as exc:
                report.add_error(f"Failed to load {yfile.name}: {exc}")
                continue
            for ctrl in controls:
                if ctrl.control_id in seen_ids:
                    report.add_error(f"Duplicate control_id '{ctrl.control_id}'")
                seen_ids.add(ctrl.control_id)
                if ctrl.framework != manifest.framework:
                    report.add_error(
                        f"Control {ctrl.control_id} framework '{ctrl.framework}' "
                        f"does not match manifest framework '{manifest.framework}'"
                    )
                sub = validate_control(ctrl)
                report.errors.extend(sub.errors)
                report.warnings.extend(sub.warnings)
                if not sub.valid:
                    report.valid = False
        report.metadata["control_count"] = len(seen_ids)

    return report
