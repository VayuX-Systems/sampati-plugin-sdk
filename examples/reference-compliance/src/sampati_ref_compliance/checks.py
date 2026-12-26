"""Deterministic Python check function example for REF-003."""

from __future__ import annotations

from sampati_sdk import CheckContext, CheckResult, CollectionStatus, EvaluationStatus


def check_audit_retention(context: CheckContext) -> list[CheckResult]:
    """Verify audit log stream is enabled, immutable, and meets retention threshold."""
    records = context.evidence_by_type.get("ref.audit_logging", [])
    min_days = int(context.params.get("min_retention_days", 180))

    if not records:
        return [
            CheckResult(
                control_id=context.control.control_id,
                resource_id="entity",
                status=EvaluationStatus.UNKNOWN,
                reason="No ref.audit_logging evidence collected yet.",
                evidence_ids=[],
            )
        ]

    results: list[CheckResult] = []
    for rec in records:
        if rec.collection_status != CollectionStatus.COMPLETE:
            results.append(
                CheckResult(
                    control_id=context.control.control_id,
                    resource_id=rec.resource_id,
                    status=EvaluationStatus.UNKNOWN,
                    reason=(
                        f"Evidence collection status is '{rec.collection_status.value}'; "
                        "cannot assert pass."
                    ),
                    evidence_ids=[rec.content_hash] if rec.content_hash else [],
                )
            )
            continue

        enabled = bool(rec.normalized.get("enabled", False))
        immutable = bool(rec.normalized.get("immutable", False))
        retention = int(rec.normalized.get("retention_days", 0))

        if enabled and immutable and retention >= min_days:
            status = EvaluationStatus.PASS
            reason = f"Audit logging enabled, immutable, retention={retention}d (>= {min_days}d)."
        elif enabled and (immutable or retention >= min_days):
            status = EvaluationStatus.PARTIAL
            reason = (
                f"Audit logging partially meets requirement: enabled={enabled}, "
                f"immutable={immutable}, retention={retention}d (target >= {min_days}d)."
            )
        else:
            status = EvaluationStatus.FAIL
            reason = (
                f"Audit logging non-compliant: enabled={enabled}, "
                f"immutable={immutable}, retention={retention}d (target >= {min_days}d)."
            )

        results.append(
            CheckResult(
                control_id=context.control.control_id,
                resource_id=rec.resource_id,
                status=status,
                reason=reason,
                evidence_ids=[rec.content_hash] if rec.content_hash else [],
                details={
                    "enabled": enabled,
                    "immutable": immutable,
                    "retention_days": retention,
                    "min_retention_days": min_days,
                },
            )
        )
    return results
