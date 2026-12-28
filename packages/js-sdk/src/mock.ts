import { buildEvidenceRecord } from "./security.js";
import type { CollectionStatus, EvidenceRecord } from "./types.js";

const DEFAULT_NORMALIZED_BY_TYPE: Record<string, Record<string, unknown>> = {
  identity_config: {
    mfa_enabled_for_admins: true,
    account_inventory_current: true,
    dormant_account_count: 0,
    authentication_policy_enforced: true,
  },
  access_control_config: {
    least_privilege_enforced: true,
    privileged_access_restricted: true,
    access_control_policy_enforced: true,
  },
  encryption_config: {
    encryption_at_rest: true,
    encryption_in_transit: true,
    encryption_standards_enforced: true,
  },
  logging_config: {
    central_logging_active: true,
    security_monitoring_active: true,
    logs_available_for_monitoring: true,
  },
  log_config: {
    log_retention_days: 180,
    log_tamper_protection_enabled: true,
    log_storage_secure: true,
    log_coverage_percent: 100,
  },
  backup_config: {
    automated_backups_enabled: true,
    backup_access_restricted: true,
  },
  security_config: {
    mfa_enabled_for_admins: true,
    encryption_at_rest: true,
    encryption_in_transit: true,
    security_logging_enabled: true,
  },
  vulnerability_scan: {
    vulnerability_management_current: true,
    security_testing_in_pipeline: true,
  },
  consent_record: {
    consent_records_complete: true,
  },
  retention_schedule: {
    retention_policy_defined: true,
  },
};

export function generateMockEvidence(options: {
  evidenceType: string;
  sourcePluginId?: string;
  count?: number;
  status?: CollectionStatus;
  collectedAt?: string;
}): EvidenceRecord[] {
  const count = Math.max(1, Math.min(100, options.count ?? 1));
  const status = options.status ?? "complete";
  const sourcePluginId = options.sourcePluginId ?? "mock.plugin";
  const normalizedBase =
    DEFAULT_NORMALIZED_BY_TYPE[options.evidenceType] ?? { configured: true };
  const records: EvidenceRecord[] = [];

  for (let i = 1; i <= count; i += 1) {
    const resourceId = `mock:${options.evidenceType}:${i}`;
    const payload = { ...normalizedBase, fixture_index: i };
    records.push(
      buildEvidenceRecord({
        evidence_type: options.evidenceType,
        resource_id: resourceId,
        resource_name: `Mock ${options.evidenceType} #${i}`,
        source_plugin_id: sourcePluginId,
        collection_status: status,
        collected_at: options.collectedAt ?? "2026-12-28T00:00:00.000Z",
        raw: payload,
        normalized: status === "error" ? {} : payload,
        collection_error: status === "error" ? "Simulated mock collection failure" : status === "partial" ? "Simulated partial API response" : null,
      }),
    );
  }

  return records;
}
