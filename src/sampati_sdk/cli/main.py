"""Scaffold CLI and contract validator for Sampati plugin authors."""

from __future__ import annotations

import json
import re
from pathlib import Path

import click

from sampati_sdk.schemas.export_json_schema import export_schemas
from sampati_sdk.testing.validator import validate_plugin_directory


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if not slug:
        raise click.BadParameter("Plugin name must contain alphanumeric characters")
    return slug


@click.group()
def cli() -> None:
    """Sampati Plugin SDK command-line toolkit."""


@cli.command("export-schemas")
@click.option("--out", "output_dir", type=click.Path(path_type=Path), default=Path("schemas"))
@click.option("--check", is_flag=True, help="Fail if existing files differ from Pydantic models.")
def export_schemas_cmd(output_dir: Path, check: bool) -> None:
    """Export frozen v1 JSON Schemas from SDK Pydantic models."""
    drifted = export_schemas(output_dir, check=check)
    if check and drifted:
        click.echo(f"Schema drift detected: {', '.join(drifted)}", err=True)
        raise SystemExit(1)
    if check:
        click.echo("All v1 schemas match with zero drift.")
    else:
        click.echo(f"Exported v1 schemas to {output_dir}")


@cli.command("validate")
@click.argument("plugin_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
def validate_cmd(plugin_dir: Path) -> None:
    """Validate a plugin directory against frozen v1 contracts."""
    report = validate_plugin_directory(plugin_dir)
    for warning in report.warnings:
        click.echo(f"WARNING: {warning}")
    if not report.valid:
        for err in report.errors:
            click.echo(f"ERROR: {err}", err=True)
        raise SystemExit(1)
    click.echo(json.dumps({"valid": True, **report.metadata}, indent=2))


@cli.command("init")
@click.argument("plugin_type", type=click.Choice(["platform", "compliance"]))
@click.argument("name")
@click.option("--out", "output_root", type=click.Path(path_type=Path), default=Path("."))
def init_cmd(plugin_type: str, name: str, output_root: Path) -> None:
    """Scaffold a new platform or compliance plugin package in minutes."""
    slug = _slugify(name)
    pkg_dir_name = f"sampati-plugin-{slug.replace('_', '-')}"
    py_pkg = f"sampati_plugin_{slug}"
    target = output_root / pkg_dir_name
    if target.exists():
        raise click.ClickException(f"Target directory already exists: {target}")

    src_dir = target / "src" / py_pkg
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "__init__.py").write_text("", encoding="utf-8")

    if plugin_type == "platform":
        plugin_id = f"custom.{slug}"
        entry_group = "sampati.platform_plugins"
        manifest = f"""schema_version: "1.0.0"
id: "{plugin_id}"
name: "{name}"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
entrypoint: "{py_pkg}.plugin:create_plugin"
description: "Platform evidence collector for {name}."
license: "MIT"
permissions:
  - scope: "read_only"
    reason: "Collect configuration metadata for compliance checks."
    read_only: true
provides_evidence_types:
  - "{slug}.settings"
config_schema:
  - name: "endpoint_url"
    label: "Endpoint URL"
    type: "url"
    required: true
  - name: "api_token"
    label: "Read-only API Token"
    type: "secret"
    required: true
    secret: true
"""
        plugin_py = f'''"""Generated Sampati platform plugin for {name}."""

from __future__ import annotations

from pathlib import Path

import yaml

from sampati_sdk import (
    CollectContext,
    CollectionStatus,
    EvidenceBatch,
    EvidenceRecord,
    HealthCheckResult,
    PlatformPlugin,
    PluginManifest,
)

PKG_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = (
    PKG_DIR / "manifest.yaml"
    if (PKG_DIR / "manifest.yaml").exists()
    else Path(__file__).resolve().parents[2] / "manifest.yaml"
)


class GeneratedPlatformPlugin(PlatformPlugin):
    def manifest(self) -> PluginManifest:
        raw = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
        return PluginManifest.model_validate(raw)

    async def health_check(self, context: CollectContext) -> HealthCheckResult:
        return HealthCheckResult(ok=True, message="Plugin scaffold ready")

    async def collect(self, context: CollectContext) -> EvidenceBatch:
        sample = context.sanitize({{"configured": True}})
        record = EvidenceRecord(
            evidence_type="{slug}.settings",
            resource_id="default",
            resource_name="{name} default",
            source_plugin_id="{plugin_id}",
            collection_status=CollectionStatus.COMPLETE,
            raw=sample,
            normalized=sample,
        ).with_computed_hash()
        return EvidenceBatch(status=CollectionStatus.COMPLETE, records=[record])


def create_plugin() -> PlatformPlugin:
    return GeneratedPlatformPlugin()
'''
    else:
        plugin_id = f"framework.{slug}"
        framework_id = slug.upper()
        entry_group = "sampati.compliance_plugins"
        (target / "controls").mkdir(parents=True, exist_ok=True)
        manifest = f"""schema_version: "1.0.0"
id: "{plugin_id}"
name: "{name}"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
entrypoint: "{py_pkg}.plugin:create_plugin"
description: "Compliance framework package for {name}."
license: "MIT"
framework: "{framework_id}"
framework_version: "2026.1"
requires_evidence_types:
  - "{slug}.settings"
"""
        (target / "controls" / "controls.yaml").write_text(
            f"""controls:
  - schema_version: "1.0.0"
    control_id: "{framework_id}-001"
    framework: "{framework_id}"
    framework_version: "2026.1"
    title: "Baseline configuration present"
    description: "Verify the target system reports configured=true."
    category: "baseline"
    severity: "medium"
    requires:
      - "{slug}.settings"
    max_evidence_age_hours: 168
    rule:
      engine: "yaml"
      quantifier: "all"
      all_of:
        - field: "configured"
          op: "equals"
          value: true
    citations:
      - source: "{name}"
        clause: "Section 1"
        excerpt: "Replace with lawyer-reviewed legal citation."
    remediation: "Configure the target system and re-run collection."
""",
            encoding="utf-8",
        )
        plugin_py = f'''"""Generated Sampati compliance plugin for {name}."""

from __future__ import annotations

from pathlib import Path

import yaml

from sampati_sdk import CompliancePlugin, ControlDefinition, PluginManifest, load_controls_yaml

ROOT_DIR = Path(__file__).resolve().parents[2]
PKG_DIR = Path(__file__).resolve().parent
ASSET_DIR = PKG_DIR if (PKG_DIR / "manifest.yaml").exists() else ROOT_DIR


class GeneratedCompliancePlugin(CompliancePlugin):
    def manifest(self) -> PluginManifest:
        raw = yaml.safe_load((ASSET_DIR / "manifest.yaml").read_text(encoding="utf-8"))
        return PluginManifest.model_validate(raw)

    def controls(self) -> list[ControlDefinition]:
        return load_controls_yaml(ASSET_DIR / "controls" / "controls.yaml")


def create_plugin() -> CompliancePlugin:
    return GeneratedCompliancePlugin()
'''

    extra_include = (
        f"\n[tool.hatch.build.targets.wheel.force-include]\n"
        f'"manifest.yaml" = "{py_pkg}/manifest.yaml"\n'
        + (
            f'"controls/controls.yaml" = "{py_pkg}/controls/controls.yaml"\n'
            if plugin_type == "compliance"
            else ""
        )
    )
    pyproject = f"""[build-system]
requires = ["hatchling>=1.25.0"]
build-backend = "hatchling.build"

[project]
name = "{pkg_dir_name}"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["sampati-sdk>=0.1.0,<0.2.0", "pyyaml>=6.0.1"]

[project.entry-points."{entry_group}"]
"{plugin_id}" = "{py_pkg}.plugin:create_plugin"

[tool.hatch.build.targets.wheel]
packages = ["src/{py_pkg}"]
{extra_include}"""
    (target / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    (target / "manifest.yaml").write_text(manifest, encoding="utf-8")
    (src_dir / "plugin.py").write_text(plugin_py, encoding="utf-8")
    click.echo(f"Scaffolded {plugin_type} plugin at {target}")
