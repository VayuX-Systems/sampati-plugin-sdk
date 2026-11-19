# SPDX-License-Identifier: MIT
# SPDX-License-Identifier: MIT
"""Plugin runtime helpers for the Sampati Python SDK."""

from __future__ import annotations

import json
import os
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

import httpx
import jsonschema

# Import generated protocol stubs when available
try:
    from sampati.plugin.v1 import plugin_pb2, plugin_pb2_grpc
except ImportError:  # pragma: no cover - generated code not yet available
    plugin_pb2 = None
    plugin_pb2_grpc = None


@dataclass
class PluginContext:
    """Context passed to a plugin during execution."""

    organisation_id: str
    config: dict[str, Any]
    window_start: datetime
    window_end: datetime
    secrets: dict[str, str] = field(default_factory=dict)


class EvidenceRecord:
    """Immutable evidence record produced by a plugin."""

    def __init__(
        self,
        id: str,
        organisation_id: str,
        source: dict[str, Any],
        result: str,
        collected_at: datetime,
        hash: str,
        prev_hash: str = "",
        valid_until: Optional[datetime] = None,
        data: Optional[dict[str, Any]] = None,
        linked_controls: Optional[list[str]] = None,
    ) -> None:
        self.id = id
        self.organisation_id = organisation_id
        self.source = source
        self.result = result
        self.collected_at = collected_at
        self.hash = hash
        self.prev_hash = prev_hash
        self.valid_until = valid_until
        self.data = data or {}
        self.linked_controls = linked_controls or []

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organisation_id": self.organisation_id,
            "source": self.source,
            "result": self.result,
            "collected_at": self.collected_at.isoformat().replace("+00:00", "Z"),
            "valid_until": self.valid_until.isoformat().replace("+00:00", "Z")
            if self.valid_until
            else None,
            "data": self.data,
            "hash": self.hash,
            "prev_hash": self.prev_hash,
            "linked_controls": self.linked_controls,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


class EvidenceResult:
    """Result of a plugin collection run."""

    def __init__(
        self,
        records: list[EvidenceRecord],
        errors: Optional[list[str]] = None,
    ) -> None:
        self.records = records
        self.errors = errors or []


class PluginRuntime(ABC):
    """
    Base class for implementing a Sampati plugin.

    Subclasses must implement `manifest`, `validate_config`, and `collect`.
    """

    def __init__(self) -> None:
        self._manifest_cache: Optional[dict[str, Any]] = None

    @property
    @abstractmethod
    def manifest(self) -> dict[str, Any]:
        """Return the plugin manifest as a dict (matching manifest.schema.json)."""
        ...

    @abstractmethod
    def validate_config(self, config: dict[str, Any]) -> tuple[bool, list[str]]:
        """
        Validate configuration and credentials.

        Returns (is_valid, list_of_errors).
        """
        ...

    @abstractmethod
    async def collect(self, context: PluginContext) -> AsyncIterator[EvidenceRecord]:
        """
        Collect evidence records for the given time window.

        Yields EvidenceRecord objects.
        """
        ...

    async def health(self) -> dict[str, Any]:
        """Return health status."""
        return {"status": "healthy", "message": "ok", "checked_at": datetime.now(timezone.utc).isoformat()}

    def run(self) -> None:
        """
        Run the plugin as a gRPC/HTTP server.

        This is the entry point when the plugin runs out-of-process.
        """
        # For the SDK alpha, we just provide the manifest for CLI validation
        # A real implementation would start a gRPC/HTTP server here
        if len(sys.argv) > 1 and sys.argv[1] == "describe":
            print(json.dumps(self.manifest, indent=2))
            return
        if len(sys.argv) > 1 and sys.argv[1] == "validate":
            config = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
            valid, errors = self.validate_config(config)
            print(json.dumps({"valid": valid, "errors": errors}))
            return
        print("Usage: python -m <plugin> [describe|validate <config_json>]", file=sys.stderr)
        sys.exit(1)

    def _load_schema(self, schema_name: str) -> dict[str, Any]:
        """Load a JSON schema from the spec directory."""
        spec_dir = os.environ.get("SAMPATI_SPEC_DIR", "/usr/share/sampati/spec")
        schema_path = os.path.join(spec_dir, f"{schema_name}.schema.json")
        with open(schema_path) as f:
            return json.load(f)

    def validate_manifest(self) -> list[str]:
        """Validate the manifest against the schema."""
        schema = self._load_schema("manifest")
        try:
            jsonschema.validate(self.manifest, schema)
            return []
        except jsonschema.ValidationError as e:
            return [str(e)]

    def validate_evidence(self, record: EvidenceRecord) -> list[str]:
        """Validate an evidence record against the schema."""
        schema = self._load_schema("evidence")
        try:
            jsonschema.validate(record.to_dict(), schema)
            return []
        except jsonschema.ValidationError as e:
            return [str(e)]
