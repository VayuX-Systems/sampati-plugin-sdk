# SPDX-License-Identifier: MIT
# SPDX-License-Identifier: MIT
"""Sampati Plugin CLI main entry point."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
import jsonschema
from rich.console import Console

console = Console()


@click.group()
@click.version_option(version="0.1.0-dev", prog_name="sampati-plugin")
def main() -> None:
    """Sampati Plugin CLI - scaffold, test, validate, sign, and publish plugins."""
    pass


@main.command()
@click.argument("plugin_type", type=click.Choice(["connector", "scanner", "notifier", "pack", "report-template"]))
@click.argument("plugin_id")
@click.option("--name", required=True, help="Human-readable plugin name")
@click.option("--output-dir", default=".", help="Output directory for scaffold")
def scaffold(plugin_type: str, plugin_id: str, name: str, output_dir: str) -> None:
    """Scaffold a new plugin structure."""
    output = Path(output_dir) / plugin_id
    output.mkdir(parents=True, exist_ok=True)

    # Create directory structure
    (output / "src").mkdir(exist_ok=True)
    (output / "tests").mkdir(exist_ok=True)
    (output / "docs").mkdir(exist_ok=True)

    # Create manifest
    manifest = {
        "id": plugin_id,
        "name": name,
        "type": plugin_type,
        "version": "0.1.0",
        "protocol": "v1",
        "licence": "Apache-2.0",
        "permissions": {
            "network_allowlist": [],
            "scopes": [],
        },
        "config": [],
        "produces": [],
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2))

    # Create README
    readme = f"""# {name}

{plugin_type.capitalize()} plugin for Sampati.

## Installation

```bash
pip install -e .
```

## Usage

This plugin implements the Sampati plugin protocol v1.
"""
    (output / "README.md").write_text(readme)

    # Create pyproject.toml
    pyproject = f"""# SPDX-License-Identifier: Apache-2.0
[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "sampati-plugin-{plugin_id}"
version = "0.1.0"
description = "{name} plugin for Sampati"
license = {{ text = "Apache-2.0" }}
authors = [{{ name = "Your Name", email = "you@example.com" }}]
requires-python = ">=3.12"
dependencies = [
    "sampati-sdk>=0.1.0",
]

[project.scripts]
{plugin_id.replace("-", "_")} = "src.{plugin_id.replace("-", "_")}:main"

[tool.setuptools.packages.find]
where = ["src"]
include = ["{plugin_id.replace("-", "_")}*"]

[tool.setuptools.package-dir]
"" = "src"
"""
    (output / "pyproject.toml").write_text(pyproject)

    # Create main plugin file
    plugin_file = f"""# SPDX-License-Identifier: Apache-2.0
\"\"\"{name} plugin for Sampati.\"\"\"

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import Any

from sampati_sdk.runtime import PluginRuntime, PluginContext, EvidenceRecord


class {plugin_id.replace("-", "_").title().replace("_", "")}Plugin(PluginRuntime):
    \"\"\"{name} plugin implementation.\"\"\"

    @property
    def manifest(self) -> dict[str, Any]:
        return {{
            "id": "{plugin_id}",
            "name": "{name}",
            "type": "{plugin_type}",
            "version": "0.1.0",
            "protocol": "v1",
            "licence": "Apache-2.0",
            "permissions": {{
                "network_allowlist": [],
                "scopes": [],
            }},
            "config": [],
            "produces": [],
        }}

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, list[str]]:
        # TODO: implement config validation
        return True, []

    async def collect(self, context: PluginContext):
        # TODO: implement evidence collection
        # Example:
        # yield EvidenceRecord(
        #     id="...",
        #     organisation_id=context.organisation_id,
        #     source={{"plugin": "{plugin_id}", "plugin_version": "0.1.0", "collector": "{plugin_type}", "check": "example_check", "subject": "example"}},
        #     result="pass",
        #     collected_at=datetime.now(timezone.utc),
        #     hash="sha256:...",
        # )
        return
        yield  # make this an async generator


def main() -> None:
    plugin = {plugin_id.replace("-", "_").title().replace("_", "")}Plugin()
    plugin.run()


if __name__ == "__main__":
    main()
"""
    (output / "src" / f"{plugin_id.replace('-', '_')}.py").write_text(plugin_file)

    console.print(f"[green]Scaffolded plugin {plugin_id} at {output}[/green]")


@main.command()
@click.argument("manifest_path", type=click.Path(exists=True, path_type=Path))
def validate(manifest_path: Path) -> None:
    """Validate a plugin manifest against the schema."""
    schema_path = Path(__file__).parent.parent.parent.parent / "spec" / "manifest.schema.json"
    if not schema_path.exists():
        console.print(f"[red]Schema not found at {schema_path}[/red]")
        sys.exit(1)

    schema = json.loads(schema_path.read_text())
    manifest = json.loads(manifest_path.read_text())

    try:
        jsonschema.validate(manifest, schema)
        console.print("[green]Manifest is valid[/green]")
    except jsonschema.ValidationError as e:
        console.print(f"[red]Validation failed: {e.message}[/red]")
        sys.exit(1)


@main.command()
@click.argument("plugin_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
def test(plugin_dir: Path) -> None:
    """Run conformance tests against a plugin."""
    console.print(f"[yellow]Running conformance tests for {plugin_dir.name}...[/yellow]")
    # TODO: implement conformance test runner
    console.print("[red]Not implemented yet[/red]")
    sys.exit(1)


if __name__ == "__main__":
    main()
