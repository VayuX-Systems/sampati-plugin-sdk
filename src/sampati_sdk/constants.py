"""Shared constants for Sampati plugin discovery and contract versioning."""

PLATFORM_ENTRY_POINT_GROUP = "sampati.platform_plugins"
COMPLIANCE_ENTRY_POINT_GROUP = "sampati.compliance_plugins"

PLUGIN_MANIFEST_SCHEMA_VERSION = "1.0.0"
EVIDENCE_SCHEMA_VERSION = "1.0.0"
CONTROL_SCHEMA_VERSION = "1.0.0"

MAX_RAW_PAYLOAD_BYTES = 1_048_576  # 1 MiB safety limit per evidence record
