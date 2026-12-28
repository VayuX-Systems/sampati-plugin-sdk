import type { PluginManifest } from "./types.js";

export interface CompatReport {
  compatible: boolean;
  plugin_id: string;
  plugin_version: string;
  target_ce_version: string;
  schema_version: string;
  sdk_version_range: string;
  checks: Array<{ name: string; ok: boolean; detail: string }>;
}

function parseSemver(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

export function satisfiesSimpleRange(version: string, range: string): boolean {
  const target = parseSemver(version);
  if (!target) return false;
  const clauses = range.split(",").map((s) => s.trim()).filter(Boolean);
  if (clauses.length === 0) return false;
  for (const clause of clauses) {
    const m = /^(>=|<=|>|<|==|=)?\s*(\d+\.\d+\.\d+)$/.exec(clause);
    if (!m) return false;
    const op = m[1] || "==";
    const bound = parseSemver(m[2]);
    if (!bound) return false;
    const cmp = compareSemver(target, bound);
    if (op === ">=" && cmp < 0) return false;
    if (op === ">" && cmp <= 0) return false;
    if (op === "<=" && cmp > 0) return false;
    if (op === "<" && cmp >= 0) return false;
    if ((op === "=" || op === "==") && cmp !== 0) return false;
  }
  return true;
}

export function checkPluginCompatibility(
  manifest: PluginManifest,
  options: { targetCeVersion?: string; supportedSdkVersion?: string } = {},
): CompatReport {
  const targetCeVersion = options.targetCeVersion ?? "0.1.0";
  const supportedSdkVersion = options.supportedSdkVersion ?? "0.1.1";
  const schemaVersion = manifest.schema_version ?? "1.0.0";
  const sdkRange = manifest.sdk_version ?? ">=0.1.0,<0.2.0";

  const checks: Array<{ name: string; ok: boolean; detail: string }> = [
    {
      name: "schema_version",
      ok: schemaVersion === "1.0.0",
      detail:
        schemaVersion === "1.0.0"
          ? "Frozen v1 schema (1.0.0) supported."
          : `Unsupported schema_version '${schemaVersion}'; expected '1.0.0'.`,
    },
    {
      name: "sdk_version",
      ok: satisfiesSimpleRange(supportedSdkVersion, sdkRange),
      detail: satisfiesSimpleRange(supportedSdkVersion, sdkRange)
        ? `SDK ${supportedSdkVersion} satisfies '${sdkRange}'.`
        : `SDK ${supportedSdkVersion} does not satisfy '${sdkRange}'.`,
    },
    {
      name: "runtime",
      ok: ["node", "binary", "yaml", null, undefined].includes(manifest.runtime),
      detail: `Runtime '${manifest.runtime ?? "default"}' is supported by Sampati CE ${targetCeVersion}.`,
    },
    {
      name: "read_only_permissions",
      ok: (manifest.permissions ?? []).every((p) => p.read_only !== false),
      detail: (manifest.permissions ?? []).every((p) => p.read_only !== false)
        ? "All declared permissions are read-only."
        : "One or more permissions declare read_only=false.",
    },
  ];

  return {
    compatible: checks.every((c) => c.ok),
    plugin_id: manifest.id,
    plugin_version: manifest.version,
    target_ce_version: targetCeVersion,
    schema_version: schemaVersion,
    sdk_version_range: sdkRange,
    checks,
  };
}
