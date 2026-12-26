"""Async contract test harness for platform and compliance plugins."""

from __future__ import annotations

from sampati_sdk.base.compliance import CompliancePlugin
from sampati_sdk.base.platform import CollectContext, PlatformPlugin
from sampati_sdk.schemas.common import PluginType, RuleEngine
from sampati_sdk.testing.validator import (
    ValidationReport,
    validate_control,
    validate_evidence_record,
    validate_manifest_dict,
)


async def run_platform_contract_test(
    plugin: PlatformPlugin,
    context: CollectContext,
) -> ValidationReport:
    """Exercise manifest, health_check, collect, schema conformance, and secret-leak checks."""
    manifest = plugin.manifest()
    _, report = validate_manifest_dict(manifest.model_dump(mode="json"))
    if manifest.plugin_type != PluginType.PLATFORM:
        report.add_error(f"Expected platform plugin, got {manifest.plugin_type.value}")
        return report

    health = await plugin.health_check(context)
    report.metadata["health_ok"] = health.ok

    batch = await plugin.collect(context)
    declared_types = set(manifest.provides_evidence_types)
    known_secrets = tuple(context.secrets.values())

    for record in batch.records:
        rec_report = validate_evidence_record(record, known_secrets=known_secrets)
        report.errors.extend(rec_report.errors)
        report.warnings.extend(rec_report.warnings)
        if not rec_report.valid:
            report.valid = False
        if record.evidence_type not in declared_types:
            report.add_error(
                f"Evidence type '{record.evidence_type}' not declared in "
                "manifest.provides_evidence_types"
            )
        if record.source_plugin_id != manifest.id:
            report.add_error(
                f"Evidence source_plugin_id '{record.source_plugin_id}' != '{manifest.id}'"
            )

    report.metadata["record_count"] = len(batch.records)
    report.metadata["batch_status"] = batch.status.value
    return report


def run_compliance_contract_test(plugin: CompliancePlugin) -> ValidationReport:
    """Exercise manifest, controls schema, unique IDs, and Python check registration."""
    manifest = plugin.manifest()
    _, report = validate_manifest_dict(manifest.model_dump(mode="json"))
    if manifest.plugin_type != PluginType.COMPLIANCE:
        report.add_error(f"Expected compliance plugin, got {manifest.plugin_type.value}")
        return report

    controls = plugin.controls()
    if not controls:
        report.add_error("Compliance plugin returned zero controls")
        return report

    check_fns = plugin.check_functions()
    declared_requires = set(manifest.requires_evidence_types)
    seen_ids: set[str] = set()

    for ctrl in controls:
        if ctrl.control_id in seen_ids:
            report.add_error(f"Duplicate control_id '{ctrl.control_id}'")
        seen_ids.add(ctrl.control_id)
        if ctrl.framework != manifest.framework:
            report.add_error(
                f"Control {ctrl.control_id} framework '{ctrl.framework}' "
                f"!= manifest framework '{manifest.framework}'"
            )
        sub = validate_control(ctrl)
        report.errors.extend(sub.errors)
        report.warnings.extend(sub.warnings)
        if not sub.valid:
            report.valid = False
        if ctrl.rule.engine == RuleEngine.PYTHON and ctrl.rule.check_function not in check_fns:
            report.add_error(
                f"Control {ctrl.control_id} references unregistered check_function "
                f"'{ctrl.rule.check_function}'"
            )
        for req in ctrl.requires:
            if declared_requires and req not in declared_requires:
                report.add_warning(
                    f"Control {ctrl.control_id} requires '{req}' not listed in manifest"
                )

    report.metadata["control_count"] = len(controls)
    report.metadata["check_function_count"] = len(check_fns)
    return report
