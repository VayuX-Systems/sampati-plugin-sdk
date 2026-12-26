import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import {
  buildEvidenceRecord,
  servePlatformPlugin,
  type CollectContext,
  type EvidenceBatch,
  type EvidenceRecord,
  type HealthCheckResult,
  type PlatformPlugin,
  type PluginManifest,
} from "@sampati/sdk";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

interface SnapshotData {
  identity_mfa: Array<Record<string, unknown>>;
  storage_encryption: Array<Record<string, unknown>>;
  audit_logging: Array<Record<string, unknown>>;
}

export const referencePlatformPlugin: PlatformPlugin = {
  manifest(): PluginManifest {
    return yaml.load(readFileSync(join(ROOT, "manifest.yaml"), "utf8")) as PluginManifest;
  },

  async healthCheck(context: CollectContext): Promise<HealthCheckResult> {
    const token = String(context.secrets.api_token ?? "");
    if (!token) {
      return { ok: false, message: "Missing required secret 'api_token'." };
    }
    const slug = String(context.config.org_slug ?? "").trim();
    if (!slug) {
      return { ok: false, message: "Missing required config 'org_slug'." };
    }
    return {
      ok: true,
      message: `Reference fixture reachable for workspace '${slug}'`,
      details: { mode: context.config.api_mode ?? "mixed" },
    };
  },

  async collect(context: CollectContext): Promise<EvidenceBatch> {
    const slug = String(context.config.org_slug ?? "demo").trim() || "demo";
    const mode = String(context.config.api_mode ?? "mixed");
    const retentionDays = Number(context.config.simulate_audit_retention_days ?? 180);
    const fixture = JSON.parse(
      readFileSync(join(ROOT, "fixtures", "default_snapshot.json"), "utf8"),
    ) as SnapshotData;

    const records: EvidenceRecord[] = [];
    const errors: string[] = [];
    let batchStatus: "complete" | "partial" | "error" = "complete";

    for (const item of fixture.identity_mfa) {
      const data = { ...item };
      if (mode === "compliant") {
        data.mfa_enabled = true;
        data.auth_method = "totp";
      }
      const raw = context.sanitize({ ...data, workspace: slug });
      const normalized = context.sanitize({
        mfa_enabled: Boolean(data.mfa_enabled),
        auth_method: String(data.auth_method),
        admin_role: Boolean(data.admin_role),
        workspace: slug,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "ref.identity_mfa",
          resource_id: `${slug}:${String(data.resource_id)}`,
          resource_name: String(data.resource_name),
          source_plugin_id: "ref.mock_platform",
          collection_status: "complete",
          raw,
          normalized,
        }),
      );
    }

    for (const item of fixture.storage_encryption) {
      const data = { ...item };
      if (mode === "compliant") {
        data.encrypted_at_rest = true;
        data.algorithm = "AES-256";
      }
      let recStatus: "complete" | "partial" = "complete";
      let recError: string | null = null;
      if (mode === "partial_failure") {
        recStatus = "partial";
        recError = "Simulated upstream API timeout while reading encryption policy";
        batchStatus = "partial";
        errors.push(`${String(data.resource_id)}: ${recError}`);
      }
      const raw = context.sanitize({ ...data, workspace: slug });
      const normalized = context.sanitize({
        encrypted_at_rest: Boolean(data.encrypted_at_rest),
        algorithm: String(data.algorithm),
        public_access_blocked: Boolean(data.public_access_blocked),
        workspace: slug,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "ref.storage_encryption",
          resource_id: `${slug}:${String(data.resource_id)}`,
          resource_name: String(data.resource_name),
          source_plugin_id: "ref.mock_platform",
          collection_status: recStatus,
          collection_error: recError,
          raw,
          normalized,
        }),
      );
    }

    for (const item of fixture.audit_logging) {
      const data: Record<string, unknown> = { ...item, retention_days: retentionDays };
      const raw = context.sanitize({ ...data, workspace: slug });
      const normalized = context.sanitize({
        enabled: Boolean(data.enabled),
        retention_days: retentionDays,
        immutable: Boolean(data.immutable),
        workspace: slug,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "ref.audit_logging",
          resource_id: `${slug}:${String(data.resource_id)}`,
          resource_name: String(data.resource_name),
          source_plugin_id: "ref.mock_platform",
          collection_status: "complete",
          raw,
          normalized,
        }),
      );
    }

    return { status: batchStatus, records, errors };
  },
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(referencePlatformPlugin);
}
