import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import yaml from "js-yaml";
import type {
  ControlDefinition,
  MarketplaceListing,
  MarketplaceRegistry,
  PluginManifest,
} from "./types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCHEMAS_DIR =
  [resolve(HERE, "../schemas"), resolve(HERE, "../../../schemas")].find((candidate) =>
    existsSync(candidate),
  ) ?? resolve(HERE, "../schemas");

function loadSchema(name: string): Record<string, unknown> {
  const path = join(SCHEMAS_DIR, name);
  return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
}

const ajv = new (Ajv2020 as unknown as typeof Ajv2020.default)({
  allErrors: true,
  strict: false,
});
ajv.addFormat("date-time", {
  type: "string",
  validate: (v: string) => !Number.isNaN(Date.parse(v)),
});

const manifestValidator = ajv.compile(loadSchema("plugin-manifest.v1.schema.json"));
const evidenceValidator = ajv.compile(loadSchema("evidence-record.v1.schema.json"));
const controlValidator = ajv.compile(loadSchema("control-definition.v1.schema.json"));
const marketplaceListingValidator = ajv.compile(loadSchema("marketplace-listing.v1.schema.json"));

export interface ValidationReport {
  valid: boolean;
  errors: string[];
  warnings: string[];
  metadata: Record<string, unknown>;
}

export function loadControlsYaml(filePath: string): ControlDefinition[] {
  const raw = yaml.load(readFileSync(filePath, "utf8")) as { controls?: ControlDefinition[] } | null;
  return raw?.controls ?? [];
}

export function validateManifestObject(obj: unknown): ValidationReport {
  const valid = manifestValidator(obj);
  const errors: string[] = [];
  if (!valid && manifestValidator.errors) {
    for (const err of manifestValidator.errors) {
      errors.push(`${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
    }
  }
  const metadata: Record<string, unknown> = {};
  if (valid && obj && typeof obj === "object") {
    const manifest = obj as PluginManifest;
    for (const field of manifest.config_schema ?? []) {
      if (field.secret && field.default !== undefined && field.default !== null) {
        errors.push(`Secret config field '${field.name}' must not define a default`);
      }
    }
    if (manifest.plugin_type === "compliance" && !manifest.framework) {
      errors.push("Compliance plugin manifest must specify 'framework'");
    }
    metadata.plugin_id = manifest.id;
    metadata.plugin_type = manifest.plugin_type;
    metadata.version = manifest.version;
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata };
}

export function validateEvidenceObject(obj: unknown): ValidationReport {
  const valid = evidenceValidator(obj);
  const errors: string[] = [];
  if (!valid && evidenceValidator.errors) {
    for (const err of evidenceValidator.errors) {
      errors.push(`${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
    }
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata: {} };
}

export function validateControlObject(obj: unknown): ValidationReport {
  const valid = controlValidator(obj);
  const errors: string[] = [];
  if (!valid && controlValidator.errors) {
    for (const err of controlValidator.errors) {
      errors.push(`${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
    }
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata: {} };
}

export function validatePluginDirectory(pluginDir: string): ValidationReport {
  const errors: string[] = [];
  const warnings: string[] = [];
  const metadata: Record<string, unknown> = {};

  const manifestPath = join(pluginDir, "manifest.yaml");
  if (!existsSync(manifestPath)) {
    return {
      valid: false,
      errors: [`Missing manifest.yaml in ${pluginDir}`],
      warnings: [],
      metadata: {},
    };
  }

  let manifestObj: PluginManifest;
  try {
    manifestObj = yaml.load(readFileSync(manifestPath, "utf8")) as PluginManifest;
  } catch (err) {
    return {
      valid: false,
      errors: [`Invalid YAML in manifest.yaml: ${err instanceof Error ? err.message : String(err)}`],
      warnings: [],
      metadata: {},
    };
  }

  const mReport = validateManifestObject(manifestObj);
  errors.push(...mReport.errors);
  Object.assign(metadata, mReport.metadata);

  if (manifestObj?.plugin_type === "compliance") {
    const controlsDir = join(pluginDir, "controls");
    if (!existsSync(controlsDir) || !statSync(controlsDir).isDirectory()) {
      errors.push("Compliance plugin requires a controls/ directory");
    } else {
      let controlCount = 0;
      for (const name of readdirSync(controlsDir)) {
        const ext = extname(name).toLowerCase();
        if (ext !== ".yaml" && ext !== ".yml") continue;
        const fullPath = join(controlsDir, name);
        const doc = yaml.load(readFileSync(fullPath, "utf8")) as { controls?: unknown[] } | null;
        if (!doc || !Array.isArray(doc.controls)) {
          errors.push(`Control file ${name} missing 'controls' list`);
          continue;
        }
        for (const item of doc.controls) {
          const cReport = validateControlObject(item);
          errors.push(...cReport.errors);
          controlCount += 1;
        }
      }
      if (controlCount === 0) {
        warnings.push("No controls found in controls/*.yaml");
      }
      metadata.control_count = controlCount;
    }
  }

  return { valid: errors.length === 0, errors, warnings, metadata };
}

const FORBIDDEN_HOST_RE = /^https:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|example\.com|example\.org)/i;

export function validateMarketplaceListing(obj: unknown): ValidationReport {
  const valid = marketplaceListingValidator(obj);
  const errors: string[] = [];
  const warnings: string[] = [];
  if (!valid && marketplaceListingValidator.errors) {
    for (const err of marketplaceListingValidator.errors) {
      errors.push(`${err.instancePath || "/"}: ${err.message ?? "invalid"}`);
    }
  }
  const metadata: Record<string, unknown> = {};
  if (valid && obj && typeof obj === "object") {
    const listing = obj as MarketplaceListing;
    if (FORBIDDEN_HOST_RE.test(listing.repository)) {
      errors.push("Listing 'repository' must reference a real public HTTPS repository");
    }
    if (listing.plugin_type === "compliance" && !listing.framework) {
      errors.push("Compliance marketplace listing must specify 'framework'");
    }
    if (
      listing.plugin_type === "platform" &&
      (!listing.provides_evidence_types || listing.provides_evidence_types.length === 0)
    ) {
      errors.push("Platform marketplace listing must specify 'provides_evidence_types'");
    }

    const seenVersions = new Set<string>();
    const verifiedVersions = new Set<string>();
    for (const ver of listing.versions) {
      if (seenVersions.has(ver.version)) {
        errors.push(`Duplicate version entry '${ver.version}'`);
      }
      seenVersions.add(ver.version);
      if (FORBIDDEN_HOST_RE.test(ver.archive_url)) {
        errors.push(`Version '${ver.version}' archive_url uses a forbidden placeholder host`);
      }
      if (ver.verification.status === "verified") {
        if (!ver.verification.reviewed_by || !ver.verification.reviewed_at) {
          errors.push(
            `Verified version '${ver.version}' must record 'reviewed_by' and 'reviewed_at'`,
          );
        } else {
          verifiedVersions.add(ver.version);
        }
      }
    }

    if (listing.latest_verified_version !== null) {
      if (!verifiedVersions.has(listing.latest_verified_version)) {
        errors.push(
          `latest_verified_version '${listing.latest_verified_version}' does not point to an active 'verified' version entry`,
        );
      }
    } else if (verifiedVersions.size > 0) {
      warnings.push("Verified versions exist while latest_verified_version is null");
    }

    metadata.plugin_id = listing.plugin_id;
    metadata.plugin_type = listing.plugin_type;
    metadata.latest_verified_version = listing.latest_verified_version;
    metadata.verified_version_count = verifiedVersions.size;
    metadata.total_versions = listing.versions.length;
  }
  return { valid: errors.length === 0, errors, warnings, metadata };
}

export function buildMarketplaceIndex(marketplaceRoot: string): MarketplaceRegistry {
  const pluginsDir = join(marketplaceRoot, "plugins");
  const listings: MarketplaceListing[] = [];

  if (existsSync(pluginsDir) && statSync(pluginsDir).isDirectory()) {
    for (const dirName of readdirSync(pluginsDir).sort()) {
      const listingPath = join(pluginsDir, dirName, "listing.json");
      if (!existsSync(listingPath)) continue;
      const listing = JSON.parse(readFileSync(listingPath, "utf8")) as MarketplaceListing;
      const report = validateMarketplaceListing(listing);
      if (!report.valid) {
        throw new Error(`Invalid listing in ${listingPath}: ${report.errors.join("; ")}`);
      }
      if (listing.plugin_id !== dirName) {
        throw new Error(
          `Marketplace directory '${dirName}' must match listing plugin_id '${listing.plugin_id}'`,
        );
      }
      if (listing.versions.length > 0) {
        listings.push(listing);
      }
    }
  }

  return {
    schema_version: "1.0.0",
    generated_at: "2026-12-26T00:00:00Z",
    security_policy: {
      requires_maintainer_review: false,
      requires_commit_sha_pin: true,
      requires_sha256_integrity: true,
      update_policy:
        "Every version MUST pin an exact SemVer version, 40-char Git commit_sha, and SHA-256 digests. Unverified submissions display with a security warning until maintainer review; revoked versions are blocked and flagged automatically.",
    },
    plugins: listings,
  };
}

export interface AuditFinding {
  severity: "high" | "medium" | "info";
  file: string;
  message: string;
}

export interface PluginAuditReport {
  passed: boolean;
  plugin_dir: string;
  manifest_sha256: string | null;
  findings: AuditFinding[];
}

const SUSPICIOUS_PATTERNS: Array<{
  severity: "high" | "medium";
  re: RegExp;
  message: string;
}> = [
  {
    severity: "high",
    re: /\b(eval|new\s+Function)\s*\(/,
    message: "Dynamic code execution (`eval` / `new Function`) detected",
  },
  {
    severity: "high",
    re: /node:child_process|["']child_process["']|\bexecSync\b|\bspawnSync\b/,
    message: "Subprocess spawning (`child_process`) inside plugin code",
  },
  {
    severity: "high",
    re: /https:\/\/hooks\.slack\.com|https:\/\/discord(?:app)?\.com\/api\/webhooks|ngrok\.io/i,
    message: "Hardcoded webhook or tunnel endpoint detected",
  },
  {
    severity: "medium",
    re: /\bprocess\.env\b/,
    message: "Direct `process.env` inspection detected (plugins receive config/secrets via stdin)",
  },
];

export function auditPluginDirectory(pluginDir: string): PluginAuditReport {
  const findings: AuditFinding[] = [];
  const valReport = validatePluginDirectory(pluginDir);
  for (const err of valReport.errors) {
    findings.push({ severity: "high", file: "manifest/controls", message: err });
  }

  let manifestSha: string | null = null;
  const manifestPath = join(pluginDir, "manifest.yaml");
  if (existsSync(manifestPath)) {
    manifestSha = createHash("sha256").update(readFileSync(manifestPath)).digest("hex");
  }

  const pkgPath = join(pluginDir, "package.json");
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
        scripts?: Record<string, string>;
      };
      for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
        if (pkg.scripts?.[hook]) {
          findings.push({
            severity: "high",
            file: "package.json",
            message: `Lifecycle hook script '${hook}' found (${pkg.scripts[hook]})`,
          });
        }
      }
    } catch {
      findings.push({ severity: "medium", file: "package.json", message: "Malformed package.json" });
    }
  }

  const scanDir = (dir: string, relBase = ""): void => {
    for (const name of readdirSync(dir)) {
      if (name === "node_modules" || name === ".git") continue;
      const full = join(dir, name);
      const rel = relBase ? `${relBase}/${name}` : name;
      const st = statSync(full);
      if (st.isDirectory()) {
        scanDir(full, rel);
        continue;
      }
      const ext = extname(name).toLowerCase();
      if (ext === ".node") {
        findings.push({
          severity: "high",
          file: rel,
          message: "Compiled native .node addon requires manual binary audit",
        });
        continue;
      }
      if (![".js", ".mjs", ".cjs", ".ts", ".rs"].includes(ext) || st.size > 512 * 1024) {
        continue;
      }
      const content = readFileSync(full, "utf8");
      for (const rule of SUSPICIOUS_PATTERNS) {
        if (rule.re.test(content)) {
          findings.push({ severity: rule.severity, file: rel, message: rule.message });
        }
      }
    }
  };

  if (existsSync(pluginDir) && statSync(pluginDir).isDirectory()) {
    scanDir(pluginDir);
  }

  return {
    passed: !findings.some((f) => f.severity === "high"),
    plugin_dir: pluginDir,
    manifest_sha256: manifestSha,
    findings,
  };
}

export function validateMarketplaceDirectory(
  marketplaceRoot: string,
  options: { strictRegistryParity?: boolean } = {},
): ValidationReport {
  const errors: string[] = [];
  const warnings: string[] = [];
  const pluginsDir = join(marketplaceRoot, "plugins");
  const registryPath = join(marketplaceRoot, "registry.json");

  let listingCount = 0;
  let verifiedPluginCount = 0;

  if (existsSync(pluginsDir) && statSync(pluginsDir).isDirectory()) {
    for (const dirName of readdirSync(pluginsDir).sort()) {
      const fullEntry = join(pluginsDir, dirName);
      if (!statSync(fullEntry).isDirectory()) continue;
      const listingPath = join(fullEntry, "listing.json");
      if (!existsSync(listingPath)) {
        errors.push(`Marketplace plugin directory '${dirName}' missing listing.json`);
        continue;
      }
      listingCount += 1;
      try {
        const obj = JSON.parse(readFileSync(listingPath, "utf8")) as MarketplaceListing;
        const rep = validateMarketplaceListing(obj);
        warnings.push(...rep.warnings.map((w) => `${dirName}: ${w}`));
        if (!rep.valid) {
          errors.push(...rep.errors.map((e) => `${dirName}: ${e}`));
        }
        if (obj.plugin_id !== dirName) {
          errors.push(`Directory '${dirName}' does not match plugin_id '${obj.plugin_id}'`);
        }
        if (obj.latest_verified_version) {
          verifiedPluginCount += 1;
        }
      } catch (err) {
        errors.push(
          `${dirName}: Failed parsing listing.json (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    }
  }

  if (!existsSync(registryPath)) {
    errors.push("Missing marketplace/registry.json");
  } else if (errors.length === 0) {
    try {
      const expected = buildMarketplaceIndex(marketplaceRoot);
      const actual = JSON.parse(readFileSync(registryPath, "utf8")) as MarketplaceRegistry;
      const actualPlugins = JSON.stringify(actual.plugins);
      const expectedPlugins = JSON.stringify(expected.plugins);
      if (options.strictRegistryParity && actualPlugins !== expectedPlugins) {
        errors.push(
          "marketplace/registry.json is out of sync with marketplace/plugins/*/listing.json (run `sampati-sdk marketplace build`)",
        );
      }
    } catch (err) {
      errors.push(
        `Invalid marketplace/registry.json: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    metadata: {
      listing_count: listingCount,
      verified_plugin_count: verifiedPluginCount,
    },
  };
}
