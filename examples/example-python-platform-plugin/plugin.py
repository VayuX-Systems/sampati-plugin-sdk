#!/usr/bin/env python3
"""Minimal zero-dependency Python plugin implementing Sampati protocol v1."""
import hashlib
import json
import sys
from datetime import datetime, timezone

PLUGIN_ID = "example.python_demo"


def manifest():
    return {
        "schema_version": "1.0.0",
        "id": PLUGIN_ID,
        "name": "Example Python Platform Plugin",
        "version": "0.1.0",
        "plugin_type": "platform",
        "sdk_version": ">=0.1.0,<0.2.0",
        "runtime": "binary",
        "entrypoint": "plugin.py",
        "command": ["python3", "plugin.py"],
        "description": "Minimal zero-dependency Python platform plugin implementing Sampati protocol v1 over stdin/stdout JSON.",
        "author": "VayuX Systems LLP",
        "license": "MIT",
        "permissions": [
            {
                "scope": "read_only",
                "reason": "Collect read-only example configuration metadata.",
                "read_only": True,
            }
        ],
        "provides_evidence_types": ["example.settings"],
        "config_schema": [
            {
                "name": "api_token",
                "label": "Read-only API Token",
                "type": "secret",
                "required": True,
                "secret": True,
            }
        ],
    }


def compute_hash(evidence_type, resource_id, status, raw, normalized):
    canonical = json.dumps(
        {
            "collection_status": status,
            "evidence_type": evidence_type,
            "normalized": normalized,
            "raw": raw,
            "resource_id": resource_id,
            "source_plugin_id": PLUGIN_ID,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def main():
    req = json.loads(sys.stdin.read() or "{}")
    if req.get("protocol_version") != "1.0.0":
        print(json.dumps({"ok": False, "error": f"Unsupported protocol_version '{req.get('protocol_version')}'"}))
        return

    method = req.get("method")
    if method == "manifest":
        print(json.dumps({"ok": True, "result": manifest()}))
    elif method == "health_check":
        token = (req.get("context") or {}).get("secrets", {}).get("api_token", "")
        print(json.dumps({"ok": True, "result": {"ok": bool(token), "message": "Python plugin ready"}}))
    elif method == "collect":
        payload = {"configured": True, "example_mfa_enabled": True}
        ev_type = "example.settings"
        res_id = "example:default"
        rec = {
            "schema_version": "1.0.0",
            "evidence_type": ev_type,
            "resource_id": res_id,
            "resource_name": "Example Python setting",
            "source_plugin_id": PLUGIN_ID,
            "collection_status": "complete",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "raw": payload,
            "normalized": payload,
            "collection_error": None,
            "content_hash": compute_hash(ev_type, res_id, "complete", payload, payload),
        }
        print(json.dumps({"ok": True, "result": {"status": "complete", "records": [rec], "errors": []}}))
    else:
        print(json.dumps({"ok": False, "error": f"Unsupported method '{method}'"}))


if __name__ == "__main__":
    main()
