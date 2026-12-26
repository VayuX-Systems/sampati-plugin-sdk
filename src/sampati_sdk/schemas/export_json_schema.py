"""Export frozen v1 JSON Schemas deterministically from Pydantic models."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sampati_sdk.schemas.control import ControlDefinition
from sampati_sdk.schemas.evidence import EvidenceRecord
from sampati_sdk.schemas.manifest import PluginManifest

SCHEMA_MAP: dict[str, type[Any]] = {
    "plugin-manifest.v1.schema.json": PluginManifest,
    "evidence-record.v1.schema.json": EvidenceRecord,
    "control-definition.v1.schema.json": ControlDefinition,
}


def build_json_schemas() -> dict[str, dict[str, Any]]:
    """Build JSON Schema dictionaries for all frozen v1 contracts."""
    out: dict[str, dict[str, Any]] = {}
    for filename, model in SCHEMA_MAP.items():
        schema = model.model_json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schema["$id"] = f"https://schemas.sampati.vayuxsystems.com/v1/{filename}"
        out[filename] = schema
    return out


def export_schemas(output_dir: Path, *, check: bool = False) -> list[str]:
    """Write schemas to output_dir, or verify existing files match with zero drift."""
    schemas = build_json_schemas()
    drifted: list[str] = []

    if not check:
        output_dir.mkdir(parents=True, exist_ok=True)

    for filename, schema in schemas.items():
        rendered = json.dumps(schema, indent=2, sort_keys=True) + "\n"
        target = output_dir / filename
        if check:
            if not target.exists() or target.read_text(encoding="utf-8") != rendered:
                drifted.append(filename)
        else:
            target.write_text(rendered, encoding="utf-8")

    return drifted
