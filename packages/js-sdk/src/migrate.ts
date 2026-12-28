import { computeEvidenceHash } from "./security.js";
import type { EvidenceRecord } from "./types.js";

export interface MigrationReport {
  from_version: string;
  to_version: string;
  warnings: string[];
  required_changes: string[];
  migrated_count: number;
}

export interface EvidenceFieldMapping {
  fromField: string;
  toField: string;
  deprecationWarning?: string;
}

export function migrateEvidenceRecord(
  record: EvidenceRecord,
  mappings: EvidenceFieldMapping[] = [],
  targetSchemaVersion = "1.0.0",
): { record: EvidenceRecord; warnings: string[]; changes: string[] } {
  const warnings: string[] = [];
  const changes: string[] = [];
  const nextNormalized = { ...record.normalized };

  for (const map of mappings) {
    if (map.fromField in nextNormalized) {
      if (map.deprecationWarning) warnings.push(map.deprecationWarning);
      nextNormalized[map.toField] = nextNormalized[map.fromField];
      if (map.toField !== map.fromField) {
        delete nextNormalized[map.fromField];
        changes.push(`Renamed normalized.${map.fromField} -> normalized.${map.toField}`);
      }
    }
  }

  if (record.schema_version !== targetSchemaVersion) {
    changes.push(`Updated schema_version ${record.schema_version} -> ${targetSchemaVersion}`);
  }

  const updated: EvidenceRecord = {
    ...record,
    schema_version: targetSchemaVersion,
    normalized: nextNormalized,
  };
  updated.content_hash = computeEvidenceHash(updated);

  return {
    record: updated,
    warnings,
    changes,
  };
}

export function analyzePluginMigration(
  manifest: { schema_version?: string; sdk_version?: string; runtime?: string | null },
  targetSchemaVersion = "1.0.0",
): MigrationReport {
  const fromVersion = manifest.schema_version ?? "1.0.0";
  const warnings: string[] = [];
  const required_changes: string[] = [];

  if (fromVersion !== targetSchemaVersion) {
    required_changes.push(
      `Update manifest.schema_version from '${fromVersion}' to '${targetSchemaVersion}'.`,
    );
  }
  if (!manifest.sdk_version) {
    warnings.push(
      "manifest.sdk_version is missing; add sdk_version: '>=0.1.0,<0.2.0' before the next major schema bump.",
    );
  }
  if (!manifest.runtime) {
    warnings.push(
      "manifest.runtime is missing; explicitly declare 'node', 'binary', or 'yaml'.",
    );
  }

  return {
    from_version: fromVersion,
    to_version: targetSchemaVersion,
    warnings,
    required_changes,
    migrated_count: required_changes.length,
  };
}
