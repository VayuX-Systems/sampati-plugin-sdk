import type { CheckContext, CheckResult } from "@sampati/sdk";

export function checkAuditRetention(context: CheckContext): CheckResult[] {
  const records = context.evidence_by_type["ref.audit_logging"] ?? [];
  const minDays = Number(context.params.min_retention_days ?? 180);

  if (records.length === 0) {
    return [
      {
        control_id: context.control.control_id,
        resource_id: "entity",
        status: "unknown",
        reason: "No ref.audit_logging evidence collected yet.",
        evidence_ids: [],
      },
    ];
  }

  const results: CheckResult[] = [];
  for (const rec of records) {
    if (rec.collection_status !== "complete") {
      results.push({
        control_id: context.control.control_id,
        resource_id: rec.resource_id,
        status: "unknown",
        reason: `Evidence collection status is '${rec.collection_status}'; cannot assert pass.`,
        evidence_ids: rec.content_hash ? [rec.content_hash] : [],
      });
      continue;
    }

    const enabled = Boolean(rec.normalized.enabled ?? false);
    const immutable = Boolean(rec.normalized.immutable ?? false);
    const retention = Number(rec.normalized.retention_days ?? 0);

    let status: CheckResult["status"];
    let reason: string;
    if (enabled && immutable && retention >= minDays) {
      status = "pass";
      reason = `Audit logging enabled, immutable, retention=${retention}d (>= ${minDays}d).`;
    } else if (enabled && (immutable || retention >= minDays)) {
      status = "partial";
      reason = `Audit logging partially meets requirement: enabled=${enabled}, immutable=${immutable}, retention=${retention}d (target >= ${minDays}d).`;
    } else {
      status = "fail";
      reason = `Audit logging non-compliant: enabled=${enabled}, immutable=${immutable}, retention=${retention}d (target >= ${minDays}d).`;
    }

    results.push({
      control_id: context.control.control_id,
      resource_id: rec.resource_id,
      status,
      reason,
      evidence_ids: rec.content_hash ? [rec.content_hash] : [],
      details: {
        enabled,
        immutable,
        retention_days: retention,
        min_retention_days: minDays,
      },
    });
  }
  return results;
}
