"""Tiny fixture-backed PlatformPlugin testing the Sampati v1 contract."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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

ROOT_DIR = Path(__file__).resolve().parents[2]
PKG_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = (
    PKG_DIR / "manifest.yaml"
    if (PKG_DIR / "manifest.yaml").exists()
    else ROOT_DIR / "manifest.yaml"
)
FIXTURE_PATH = (
    PKG_DIR / "fixtures" / "default_snapshot.json"
    if (PKG_DIR / "fixtures" / "default_snapshot.json").exists()
    else ROOT_DIR / "fixtures" / "default_snapshot.json"
)


class ReferenceMockPlatformPlugin(PlatformPlugin):
    """Contract-test plugin emitting deterministic fixture records without external calls."""

    def manifest(self) -> PluginManifest:
        raw = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
        return PluginManifest.model_validate(raw)

    async def health_check(self, context: CollectContext) -> HealthCheckResult:
        token = context.secrets.get("api_token", "")
        if not token:
            return HealthCheckResult(
                ok=False,
                message="Missing required secret 'api_token'.",
            )
        slug = str(context.config.get("org_slug", "")).strip()
        if not slug:
            return HealthCheckResult(
                ok=False,
                message="Missing required config 'org_slug'.",
            )
        return HealthCheckResult(
            ok=True,
            message=f"Reference fixture reachable for workspace '{slug}'",
            details={"mode": context.config.get("api_mode", "mixed")},
        )

    async def collect(self, context: CollectContext) -> EvidenceBatch:
        slug = str(context.config.get("org_slug", "demo")).strip() or "demo"
        mode = str(context.config.get("api_mode", "mixed"))
        retention_days = int(context.config.get("simulate_audit_retention_days", 180))
        fixture: dict[str, list[dict[str, Any]]] = json.loads(
            FIXTURE_PATH.read_text(encoding="utf-8")
        )

        records: list[EvidenceRecord] = []
        errors: list[str] = []
        batch_status = CollectionStatus.COMPLETE

        for item in fixture["identity_mfa"]:
            data = dict(item)
            if mode == "compliant":
                data["mfa_enabled"] = True
                data["auth_method"] = "totp"
            # Intentionally test context.sanitize even if a fixture ever held a secret-like field
            raw_payload = context.sanitize({**data, "workspace": slug})
            norm_payload = context.sanitize(
                {
                    "mfa_enabled": bool(data["mfa_enabled"]),
                    "auth_method": str(data["auth_method"]),
                    "admin_role": bool(data["admin_role"]),
                    "workspace": slug,
                }
            )
            records.append(
                EvidenceRecord(
                    evidence_type="ref.identity_mfa",
                    resource_id=f"{slug}:{data['resource_id']}",
                    resource_name=str(data["resource_name"]),
                    source_plugin_id="ref.mock_platform",
                    collection_status=CollectionStatus.COMPLETE,
                    raw=raw_payload,
                    normalized=norm_payload,
                ).with_computed_hash()
            )

        for item in fixture["storage_encryption"]:
            data = dict(item)
            if mode == "compliant":
                data["encrypted_at_rest"] = True
                data["algorithm"] = "AES-256"
            rec_status = CollectionStatus.COMPLETE
            rec_error: str | None = None
            if mode == "partial_failure":
                rec_status = CollectionStatus.PARTIAL
                rec_error = "Simulated upstream API timeout while reading encryption policy"
                batch_status = CollectionStatus.PARTIAL
                errors.append(f"{data['resource_id']}: {rec_error}")
            raw_payload = context.sanitize({**data, "workspace": slug})
            norm_payload = context.sanitize(
                {
                    "encrypted_at_rest": bool(data["encrypted_at_rest"]),
                    "algorithm": str(data["algorithm"]),
                    "public_access_blocked": bool(data["public_access_blocked"]),
                    "workspace": slug,
                }
            )
            records.append(
                EvidenceRecord(
                    evidence_type="ref.storage_encryption",
                    resource_id=f"{slug}:{data['resource_id']}",
                    resource_name=str(data["resource_name"]),
                    source_plugin_id="ref.mock_platform",
                    collection_status=rec_status,
                    collection_error=rec_error,
                    raw=raw_payload,
                    normalized=norm_payload,
                ).with_computed_hash()
            )

        for item in fixture["audit_logging"]:
            data = dict(item)
            data["retention_days"] = retention_days
            raw_payload = context.sanitize({**data, "workspace": slug})
            norm_payload = context.sanitize(
                {
                    "enabled": bool(data["enabled"]),
                    "retention_days": retention_days,
                    "immutable": bool(data["immutable"]),
                    "workspace": slug,
                }
            )
            records.append(
                EvidenceRecord(
                    evidence_type="ref.audit_logging",
                    resource_id=f"{slug}:{data['resource_id']}",
                    resource_name=str(data["resource_name"]),
                    source_plugin_id="ref.mock_platform",
                    collection_status=CollectionStatus.COMPLETE,
                    raw=raw_payload,
                    normalized=norm_payload,
                ).with_computed_hash()
            )

        return EvidenceBatch(status=batch_status, records=records, errors=errors)


def create_plugin() -> PlatformPlugin:
    return ReferenceMockPlatformPlugin()
