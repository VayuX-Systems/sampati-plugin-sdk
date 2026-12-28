import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import yaml from "js-yaml";
import { SDK_VERSION, V1_SCHEMA_VERSION, type PluginManifest } from "./types.js";
import { validateManifestObject } from "./validator.js";

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const CLAUSE_RE = /^(>=|<=|==|>|<|=|\^|~)?\s*(.+)$/;
const DEFAULT_SDK_RANGE = ">=0.1.0,<0.2.0";

export interface ParsedSemver {
  major: bigint;
  minor: bigint;
  patch: bigint;
  prerelease: string[];
}

export interface RangeCheckResult {
  ok: boolean;
  reason: string;
}

export interface CompatibilityCheckItem {
  name: "manifest" | "schema_version" | "sdk_version" | "ce_version";
  status: "pass" | "fail";
  message: string;
}

export interface CompatibilityReport {
  compatible: boolean;
  plugin_id: string | null;
  plugin_version: string | null;
  schema_version: string | null;
  sdk_version_range: string | null;
  target_sdk_version: string;
  target_ce_version: string | null;
  checks: CompatibilityCheckItem[];
}

export interface CompatibilityOptions {
  sdkVersion?: string;
  ceVersion?: string;
  explicitSdkVersion?: boolean;
}

function cmpBigInt(a: bigint, b: bigint): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function parseSemver(value: string): ParsedSemver | null {
  const match = SEMVER_RE.exec(value);
  if (!match) return null;
  const prerelease = match[4] ? match[4].split(".") : [];
  for (const part of prerelease) {
    if (/^\d+$/.test(part) && part.length > 1 && part.startsWith("0")) {
      return null;
    }
  }
  return {
    major: BigInt(match[1]),
    minor: BigInt(match[2]),
    patch: BigInt(match[3]),
    prerelease,
  };
}

export function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  const majorCmp = cmpBigInt(a.major, b.major);
  if (majorCmp !== 0) return majorCmp;
  const minorCmp = cmpBigInt(a.minor, b.minor);
  if (minorCmp !== 0) return minorCmp;
  const patchCmp = cmpBigInt(a.patch, b.patch);
  if (patchCmp !== 0) return patchCmp;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.min(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const left = a.prerelease[i];
    const right = b.prerelease[i];
    if (left === right) continue;
    const leftNum = /^\d+$/.test(left);
    const rightNum = /^\d+$/.test(right);
    if (leftNum && rightNum) return cmpBigInt(BigInt(left), BigInt(right));
    if (leftNum) return -1;
    if (rightNum) return 1;
    return left < right ? -1 : 1;
  }
  return a.prerelease.length - b.prerelease.length;
}

function caretUpperBound(v: ParsedSemver): ParsedSemver {
  if (v.major > 0n) return { major: v.major + 1n, minor: 0n, patch: 0n, prerelease: ["0"] };
  if (v.minor > 0n) return { major: 0n, minor: v.minor + 1n, patch: 0n, prerelease: ["0"] };
  return { major: 0n, minor: 0n, patch: v.patch + 1n, prerelease: ["0"] };
}

function tildeUpperBound(v: ParsedSemver): ParsedSemver {
  return { major: v.major, minor: v.minor + 1n, patch: 0n, prerelease: ["0"] };
}

export function checkSemverRange(version: string, range: string): RangeCheckResult {
  const target = parseSemver(version);
  if (!target) {
    return {
      ok: false,
      reason: `invalid version '${version}' (expected SemVer like 0.1.0)`,
    };
  }
  if (!range.trim()) {
    return { ok: false, reason: "version range is empty" };
  }

  const rawClauses = range.split(",");
  const parsedClauses: Array<{ op: string; bound: ParsedSemver; raw: string }> = [];
  for (const part of rawClauses) {
    const trimmed = part.trim();
    if (!trimmed) {
      return { ok: false, reason: `invalid empty clause in range '${range}'` };
    }
    const match = CLAUSE_RE.exec(trimmed);
    if (!match) {
      return { ok: false, reason: `invalid clause '${trimmed}' in range '${range}'` };
    }
    const op = match[1] ?? "==";
    const bound = parseSemver(match[2]);
    if (!bound) {
      return { ok: false, reason: `invalid version '${match[2]}' in range '${range}'` };
    }
    parsedClauses.push({ op, bound, raw: trimmed });
  }

  if (
    target.prerelease.length > 0 &&
    !parsedClauses.some(
      (c) =>
        c.bound.prerelease.length > 0 &&
        c.bound.major === target.major &&
        c.bound.minor === target.minor &&
        c.bound.patch === target.patch,
    )
  ) {
    return {
      ok: false,
      reason: `prerelease '${version}' does not match any prerelease tuple in range '${range}'`,
    };
  }

  for (const { op, bound, raw } of parsedClauses) {
    const cmp = compareSemver(target, bound);
    let ok = false;
    if (op === ">=") ok = cmp >= 0;
    else if (op === "<=") ok = cmp <= 0;
    else if (op === ">") ok = cmp > 0;
    else if (op === "<") ok = cmp < 0;
    else if (op === "=" || op === "==") ok = cmp === 0;
    else if (op === "^") ok = cmp >= 0 && compareSemver(target, caretUpperBound(bound)) < 0;
    else if (op === "~") ok = cmp >= 0 && compareSemver(target, tildeUpperBound(bound)) < 0;

    if (!ok) {
      return {
        ok: false,
        reason: `version '${version}' does not satisfy '${raw}' (required '${range}')`,
      };
    }
  }

  return { ok: true, reason: `version '${version}' satisfies '${range}'` };
}

export function checkPluginCompatibility(
  pluginDir: string,
  options: CompatibilityOptions = {},
): CompatibilityReport {
  const explicitSdk = options.explicitSdkVersion ?? options.sdkVersion !== undefined;
  const targetSdkVersion = options.sdkVersion ?? SDK_VERSION;
  const targetCeVersion = options.ceVersion ?? null;
  const checks: CompatibilityCheckItem[] = [];

  const fail = (
    item: CompatibilityCheckItem,
    manifest: Partial<PluginManifest> = {},
  ): CompatibilityReport => {
    checks.push(item);
    return {
      compatible: false,
      plugin_id: manifest.id ?? null,
      plugin_version: manifest.version ?? null,
      schema_version: manifest.schema_version ?? null,
      sdk_version_range: manifest.sdk_version ?? null,
      target_sdk_version: targetSdkVersion,
      target_ce_version: targetCeVersion,
      checks,
    };
  };

  const manifestPath = join(pluginDir, "manifest.yaml");
  if (!existsSync(manifestPath)) {
    return fail({
      name: "manifest",
      status: "fail",
      message: `manifest.yaml not found in ${pluginDir}. Hint: pass a plugin directory containing manifest.yaml.`,
    });
  }

  let manifestText: string;
  try {
    manifestText = readFileSync(manifestPath, "utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return fail({
      name: "manifest",
      status: "fail",
      message: `manifest.yaml could not be read (${msg}). Hint: check file permissions.`,
    });
  }

  let rawManifest: unknown;
  try {
    rawManifest = yaml.load(manifestText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return fail({
      name: "manifest",
      status: "fail",
      message: `manifest.yaml has invalid YAML (${msg}). Hint: check indentation and quotes.`,
    });
  }

  const mReport = validateManifestObject(rawManifest);
  if (!mReport.valid) {
    return fail({
      name: "manifest",
      status: "fail",
      message: mReport.errors.join("; "),
    });
  }

  const manifest = rawManifest as PluginManifest;
  checks.push({
    name: "manifest",
    status: "pass",
    message: `manifest.yaml valid for '${manifest.id}' v${manifest.version}`,
  });

  const schemaVersion = manifest.schema_version ?? V1_SCHEMA_VERSION;
  const parsedSchema = parseSemver(schemaVersion);
  const expectedSchema = parseSemver(V1_SCHEMA_VERSION);
  if (!parsedSchema || !expectedSchema || parsedSchema.major !== expectedSchema.major) {
    checks.push({
      name: "schema_version",
      status: "fail",
      message: `schema_version '${schemaVersion}' is incompatible with SDK schema v${expectedSchema?.major ?? 1}.x. Hint: use schema_version '${V1_SCHEMA_VERSION}'.`,
    });
  } else {
    checks.push({
      name: "schema_version",
      status: "pass",
      message: `schema_version '${schemaVersion}' matches v${expectedSchema.major}.x`,
    });
  }

  const sdkRange = manifest.sdk_version ?? DEFAULT_SDK_RANGE;
  const sdkRes = checkSemverRange(targetSdkVersion, sdkRange);
  checks.push({
    name: "sdk_version",
    status: sdkRes.ok ? "pass" : "fail",
    message: sdkRes.ok
      ? `target SDK ${sdkRes.reason}`
      : `target SDK ${sdkRes.reason}. Hint: update sdk_version in manifest.yaml or target a matching SDK version.`,
  });

  if (targetCeVersion !== null) {
    const parsedCe = parseSemver(targetCeVersion);
    if (!parsedCe) {
      checks.push({
        name: "ce_version",
        status: "fail",
        message: `invalid CE version '${targetCeVersion}' (expected SemVer like 0.1.0).`,
      });
    } else if (explicitSdk) {
      checks.push({
        name: "ce_version",
        status: sdkRes.ok ? "pass" : "fail",
        message: sdkRes.ok
          ? `target CE '${targetCeVersion}' checked using explicit --sdk-version '${targetSdkVersion}' (no CE-to-SDK matrix defined in v1)`
          : `target CE '${targetCeVersion}' could not be verified because explicit --sdk-version '${targetSdkVersion}' failed compatibility check`,
      });
    } else {
      const ceRes = checkSemverRange(targetCeVersion, sdkRange);
      checks.push({
        name: "ce_version",
        status: ceRes.ok ? "pass" : "fail",
        message: ceRes.ok
          ? `target CE ${ceRes.reason} (provisional check against plugin sdk_version range; no CE-to-SDK matrix defined in v1)`
          : `target CE ${ceRes.reason} (provisional check against plugin sdk_version range). Hint: if CE '${targetCeVersion}' ships a different SDK version, re-run with --sdk-version <version>.`,
      });
    }
  }

  return {
    compatible: checks.every((c) => c.status === "pass"),
    plugin_id: manifest.id,
    plugin_version: manifest.version,
    schema_version: schemaVersion,
    sdk_version_range: sdkRange,
    target_sdk_version: targetSdkVersion,
    target_ce_version: targetCeVersion,
    checks,
  };
}
