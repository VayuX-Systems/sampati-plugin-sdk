# SPDX-License-Identifier: MIT
# SPDX-License-Identifier: MIT
"""Evidence helpers for the Sampati Python SDK."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any


def compute_hash(record: dict[str, Any], prev_hash: str = "") -> str:
    """
    Compute SHA-256 hash of an evidence record.

    The hash is computed over the canonical JSON representation of the record
    (with keys sorted) plus the previous hash in the chain.
    """
    # Create a deterministic representation
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    content = f"{canonical}{prev_hash}".encode()
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def create_evidence_record(
    organisation_id: str,
    plugin: str,
    plugin_version: str,
    collector: str,
    check: str,
    subject: str,
    result: str,
    data: dict[str, Any],
    prev_hash: str = "",
    valid_until: datetime | None = None,
    linked_controls: list[str] | None = None,
) -> dict[str, Any]:
    """Create a new evidence record with computed hash."""
    record = {
        "id": str(uuid.uuid7()) if hasattr(uuid, "uuid7") else str(uuid.uuid4()),
        "organisation_id": organisation_id,
        "source": {
            "plugin": plugin,
            "plugin_version": plugin_version,
            "collector": collector,
            "check": check,
            "subject": subject,
        },
        "result": result,
        "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "valid_until": valid_until.isoformat().replace("+00:00", "Z")
        if valid_until
        else None,
        "data": data,
        "prev_hash": prev_hash,
        "linked_controls": linked_controls or [],
    }
    record["hash"] = compute_hash(record, prev_hash)
    return record
