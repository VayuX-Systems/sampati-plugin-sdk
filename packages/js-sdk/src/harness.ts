import { findSecretLeaks } from "./security.js";
import type { CollectContext, CompliancePlugin, PlatformPlugin } from "./types.js";
import {
  type ValidationReport,
  validateControlObject,
  validateEvidenceObject,
  validateManifestObject,
} from "./validator.js";

export async function runPlatformContractTest(
  plugin: PlatformPlugin,
  context: CollectContext,
): Promise<ValidationReport> {
  const errors: string[] = [];
  const metadata: Record<string, unknown> = {};

  const manifest = plugin.manifest();
  const mRep = validateManifestObject(manifest);
  errors.push(...mRep.errors);
  Object.assign(metadata, mRep.metadata);

  try {
    const health = await plugin.healthCheck(context);
    metadata.health_ok = health.ok;
  } catch (err) {
    errors.push(`healthCheck threw: ${err instanceof Error ? err.message : String(err)}`);
  }

  const knownSecrets = Object.values(context.secrets);
  try {
    const batch = await plugin.collect(context);
    metadata.record_count = batch.records.length;
    for (const rec of batch.records) {
      const eRep = validateEvidenceObject(rec);
      errors.push(...eRep.errors);
      const leaks = findSecretLeaks(rec, knownSecrets);
      for (const leak of leaks) {
        errors.push(`Secret leak in ${rec.resource_id}: ${leak}`);
      }
    }
  } catch (err) {
    errors.push(`collect threw: ${err instanceof Error ? err.message : String(err)}`);
  }

  return { valid: errors.length === 0, errors, warnings: [], metadata };
}

export function runComplianceContractTest(plugin: CompliancePlugin): ValidationReport {
  const errors: string[] = [];
  const metadata: Record<string, unknown> = {};

  const manifest = plugin.manifest();
  const mRep = validateManifestObject(manifest);
  errors.push(...mRep.errors);
  Object.assign(metadata, mRep.metadata);

  const controls = plugin.controls();
  metadata.control_count = controls.length;
  const seen = new Set<string>();
  const fns = plugin.checkFunctions ? plugin.checkFunctions() : {};

  for (const ctrl of controls) {
    if (seen.has(ctrl.control_id)) {
      errors.push(`Duplicate control_id '${ctrl.control_id}'`);
    }
    seen.add(ctrl.control_id);
    const cRep = validateControlObject(ctrl);
    errors.push(...cRep.errors);
    if (ctrl.rule.engine === "subprocess") {
      const fnName = ctrl.rule.check_function ?? "";
      if (!fnName || !fns[fnName]) {
        errors.push(`Control '${ctrl.control_id}' references missing check_function '${fnName}'`);
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings: [], metadata };
}
