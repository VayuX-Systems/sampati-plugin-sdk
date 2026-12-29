import type { PluginManifest } from "./types.js";
import { SDK_VERSION } from "./types.js";

export interface CompatReport {
  compatible: boolean;
  plugin_id: string;
  plugin_version: string;
  target_ce_version: string;
  schema_version: string;
  sdk_version_range: string;
  checks: Array<{ name: string; ok: boolean; detail: string }>;
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemver(v: string): ParsedSemver | null {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  // Release version is greater than prerelease of same major.minor.patch.
  if (a.prerelease.length === 0 && b.prerelease.length > 0) return 1;
  if (a.prerelease.length > 0 && b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

/**
 * Release coupling (see README "Compatibility"): during the 0.x beta line,
 * SDK 0.1.x supports Sampati CE >=0.1.0 <0.2.0. Compatibility is a range
 * rule, not a closed list: a future CE release inside the range is
 * supported without an SDK update; outside the range it fails by name.
 */
export const SUPPORTED_CE_RANGE = ">=0.1.0,<0.2.0";
export const DEFAULT_SDK_VERSION = SDK_VERSION;

export function isCeVersionSupported(ceVersion: string): boolean {
  return satisfiesSimpleRange(ceVersion.trim(), SUPPORTED_CE_RANGE);
}

/**
 * The SDK version a CE release is expected to pair with. In-range CE
 * versions resolve to this SDK's own version; out-of-range or unparseable
 * versions resolve to null (never a silent pass).
 */
export function resolveSdkVersionForCe(ceVersion: string): string | null {
  return isCeVersionSupported(ceVersion) ? SDK_VERSION : null;
}

export function satisfiesSimpleRange(version: string, range: string): boolean {
  const target = parseSemver(version);
  if (!target) return false;
  const clauses = range.split(",").map((s) => s.trim()).filter(Boolean);
  if (clauses.length === 0) return false;
  for (const clause of clauses) {
    const m = /^(>=|<=|>|<|==|=|\^|~)?\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(clause);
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
    if (op === "^") {
      if (cmp < 0) return false;
      const upper: ParsedSemver =
        bound.major > 0
          ? { major: bound.major + 1, minor: 0, patch: 0, prerelease: [] }
          : bound.minor > 0
            ? { major: 0, minor: bound.minor + 1, patch: 0, prerelease: [] }
            : { major: 0, minor: 0, patch: bound.patch + 1, prerelease: [] };
      if (compareSemver(target, upper) >= 0) return false;
    }
    if (op === "~") {
      if (cmp < 0) return false;
      const upper: ParsedSemver = { major: bound.major, minor: bound.minor + 1, patch: 0, prerelease: [] };
      if (compareSemver(target, upper) >= 0) return false;
    }
  }
  return true;
}

export function checkPluginCompatibility(
  manifest: PluginManifest,
  options: { targetCeVersion?: string; supportedSdkVersion?: string } = {},
): CompatReport {
  const targetCeVersion = options.targetCeVersion ?? SDK_VERSION;
  const resolvedSdk =
    options.supportedSdkVersion ?? resolveSdkVersionForCe(targetCeVersion);
  const supportedSdkVersion = resolvedSdk ?? "unknown";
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
      ok: resolvedSdk !== null && satisfiesSimpleRange(resolvedSdk, sdkRange),
      detail:
        resolvedSdk === null
          ? `Sampati CE ${targetCeVersion} is NOT supported (supported CE range ${SUPPORTED_CE_RANGE}; found ${targetCeVersion}). Pass --sdk-version explicitly only if you know this pairing is safe.`
          : satisfiesSimpleRange(resolvedSdk, sdkRange)
            ? `Sampati CE ${targetCeVersion} is supported (supported CE range ${SUPPORTED_CE_RANGE}); SDK ${supportedSdkVersion} satisfies '${sdkRange}'.`
            : `Sampati CE ${targetCeVersion} is NOT supported for this plugin: SDK ${supportedSdkVersion} does not satisfy '${sdkRange}' (supported CE range ${SUPPORTED_CE_RANGE}).`,
    },
    {
      name: "runtime",
      ok: ["node", "binary", "yaml", null, undefined].includes(manifest.runtime),
      detail: ["node", "binary", "yaml", null, undefined].includes(manifest.runtime)
        ? `Runtime '${manifest.runtime ?? "default"}' is supported by Sampati CE ${targetCeVersion}.`
        : `Runtime '${String(manifest.runtime)}' is NOT supported by Sampati CE ${targetCeVersion}.`,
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
