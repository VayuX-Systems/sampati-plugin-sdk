import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020, { type ErrorObject } from "ajv/dist/2020.js";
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

function pointerToField(instancePath: string, extra?: string): string {
  const parts = instancePath
    .split("/")
    .filter(Boolean)
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  if (extra) parts.push(extra);
  return parts.length > 0 ? parts.join(".") : "/";
}

function formatSchemaError(err: ErrorObject, file: string, prefix = ""): string {
  const params = err.params as Record<string, unknown>;
  const baseField = pointerToField(err.instancePath);
  const joinField = (name: string): string => (prefix ? `${prefix}.${name}` : name);

  switch (err.keyword) {
    case "required": {
      const missing = String(params.missingProperty ?? "");
      const field = joinField(pointerToField(err.instancePath, missing));
      return `${file} [${field}]: missing required field. Hint: add '${missing}' to this object.`;
    }
    case "additionalProperties": {
      const extra = String(params.additionalProperty ?? "");
      const field = joinField(pointerToField(err.instancePath, extra));
      return `${file} [${field}]: unknown field is not allowed. Hint: remove '${extra}' or check spelling against the schema.`;
    }
    case "enum": {
      const allowed = Array.isArray(params.allowedValues)
        ? params.allowedValues.map((v) => JSON.stringify(v)).join(", ")
        : "";
      const field = joinField(baseField);
      return `${file} [${field}]: must be one of ${allowed}. Hint: update '${field}' to an allowed value.`;
    }
    case "type": {
      const expected = String(params.type ?? "valid type");
      const field = joinField(baseField);
      return `${file} [${field}]: must be of type '${expected}'. Hint: change '${field}' to a ${expected}.`;
    }
    case "pattern": {
      const pattern = String(params.pattern ?? "");
      const field = joinField(baseField);
      if (field.endsWith("commit_sha")) {
        return `${file} [${field}]: must be a full 40-character lowercase Git commit SHA. Hint: run 'git rev-parse HEAD' instead of using a branch or tag name.`;
      }
      return `${file} [${field}]: invalid format (must match ${pattern}). Hint: update '${field}' to match the required pattern.`;
    }
    case "minLength": {
      const limit = String(params.limit ?? 1);
      const field = joinField(baseField);
      return `${file} [${field}]: value is too short (minimum ${limit} characters). Hint: provide at least ${limit} characters for '${field}'.`;
    }
    case "maxLength": {
      const limit = String(params.limit ?? 0);
      const field = joinField(baseField);
      return `${file} [${field}]: value is too long (maximum ${limit} characters). Hint: shorten '${field}'.`;
    }
    case "minItems": {
      const limit = String(params.limit ?? 1);
      const field = joinField(baseField);
      return `${file} [${field}]: must contain at least ${limit} item(s). Hint: add an entry to '${field}'.`;
    }
    case "minimum":
    case "maximum": {
      const comparison = String(params.comparison ?? "");
      const limit = String(params.limit ?? "");
      const field = joinField(baseField);
      return `${file} [${field}]: must be ${comparison} ${limit}. Hint: adjust '${field}' to stay within range.`;
    }
    case "format": {
      const fmt = String(params.format ?? "");
      const field = joinField(baseField);
      const hint =
        fmt === "date-time"
          ? "use an ISO-8601 timestamp like 2026-12-26T00:00:00Z."
          : `provide a valid ${fmt} value.`;
      return `${file} [${field}]: invalid ${fmt} format. Hint: ${hint}`;
    }
    default: {
      const field = joinField(baseField);
      return `${file} [${field}]: ${err.message ?? "invalid value"}. Hint: check '${field}' against the schema.`;
    }
  }
}

function formatYamlError(file: string, err: unknown): string {
  const e = err as { reason?: string; mark?: { line?: number; column?: number }; message?: string };
  if (e?.mark && typeof e.mark.line === "number" && typeof e.mark.column === "number") {
    const loc = `line ${e.mark.line + 1}, col ${e.mark.column + 1}`;
    const reason = e.reason ?? e.message ?? "syntax error";
    return `${file} (${loc}): invalid YAML (${reason}). Hint: check indentation, colons, and quotes.`;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return `${file}: invalid YAML (${msg}). Hint: check indentation, colons, and quotes.`;
}

export function validateManifestObject(obj: unknown, file = "manifest.yaml"): ValidationReport {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return {
      valid: false,
      errors: [
        `${file} [/]: must be a YAML object (key: value pairs). Hint: define fields like schema_version, id, name, version, and plugin_type.`,
      ],
      warnings: [],
      metadata: {},
    };
  }
  const valid = manifestValidator(obj);
  const errors: string[] = [];
  if (!valid && manifestValidator.errors) {
    for (const err of manifestValidator.errors) {
      errors.push(formatSchemaError(err, file));
    }
  }
  const metadata: Record<string, unknown> = {};
  if (valid && obj && typeof obj === "object") {
    const manifest = obj as PluginManifest;
    for (const field of manifest.config_schema ?? []) {
      if (field.secret && field.default !== undefined && field.default !== null) {
        errors.push(
          `${file} [config_schema.${field.name}.default]: secret field must not define a default value. Hint: remove 'default' from '${field.name}'.`,
        );
      }
    }
    if (manifest.plugin_type === "compliance" && !manifest.framework) {
      errors.push(
        `${file} [framework]: required for compliance plugins. Hint: set 'framework' (for example, "DPDP" or "ISO27001").`,
      );
    }
    metadata.plugin_id = manifest.id;
    metadata.plugin_type = manifest.plugin_type;
    metadata.version = manifest.version;
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata };
}

export function validateEvidenceObject(obj: unknown, file = "evidence.json"): ValidationReport {
  const valid = evidenceValidator(obj);
  const errors: string[] = [];
  if (!valid && evidenceValidator.errors) {
    for (const err of evidenceValidator.errors) {
      errors.push(formatSchemaError(err, file));
    }
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata: {} };
}

export function validateControlObject(
  obj: unknown,
  file = "controls.yaml",
  fieldPrefix = "",
): ValidationReport {
  const valid = controlValidator(obj);
  const errors: string[] = [];
  if (!valid && controlValidator.errors) {
    for (const err of controlValidator.errors) {
      errors.push(formatSchemaError(err, file, fieldPrefix));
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
      errors: [
        `manifest.yaml: file not found in ${pluginDir}. Hint: add manifest.yaml or run 'sampati-sdk init platform|compliance <name>'.`,
      ],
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
      errors: [formatYamlError("manifest.yaml", err)],
      warnings: [],
      metadata: {},
    };
  }

  const mReport = validateManifestObject(manifestObj, "manifest.yaml");
  errors.push(...mReport.errors);
  Object.assign(metadata, mReport.metadata);

  if (manifestObj?.plugin_type === "compliance") {
    const controlsDir = join(pluginDir, "controls");
    if (!existsSync(controlsDir) || !statSync(controlsDir).isDirectory()) {
      errors.push(
        `controls/: directory not found in ${pluginDir}. Hint: create controls/ with a .yaml file defining a 'controls' list.`,
      );
    } else {
      let controlCount = 0;
      for (const name of readdirSync(controlsDir)) {
        const ext = extname(name).toLowerCase();
        if (ext !== ".yaml" && ext !== ".yml") continue;
        const fullPath = join(controlsDir, name);
        const relFile = `controls/${name}`;
        let doc: { controls?: unknown[] } | null;
        try {
          doc = yaml.load(readFileSync(fullPath, "utf8")) as { controls?: unknown[] } | null;
        } catch (err) {
          errors.push(formatYamlError(relFile, err));
          continue;
        }
        if (!doc || !Array.isArray(doc.controls)) {
          errors.push(
            `${relFile} [controls]: expected a 'controls' list. Hint: wrap control items under a top-level 'controls:' key.`,
          );
          continue;
        }
        for (const [idx, item] of doc.controls.entries()) {
          const cReport = validateControlObject(item, relFile, `controls[${idx}]`);
          errors.push(...cReport.errors);
          controlCount += 1;
        }
      }
      if (controlCount === 0) {
        warnings.push("controls/: no controls found in *.yaml files");
      }
      metadata.control_count = controlCount;
    }
  }

  return { valid: errors.length === 0, errors, warnings, metadata };
}

const FORBIDDEN_HOST_RE = /^https:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|example\.com|example\.org)/i;

export function validateMarketplaceListing(obj: unknown, file = "listing.json"): ValidationReport {
  const valid = marketplaceListingValidator(obj);
  const errors: string[] = [];
  const warnings: string[] = [];
  if (!valid && marketplaceListingValidator.errors) {
    for (const err of marketplaceListingValidator.errors) {
      errors.push(formatSchemaError(err, file));
    }
  }
  const metadata: Record<string, unknown> = {};
  if (valid && obj && typeof obj === "object") {
    const listing = obj as MarketplaceListing;
    if (FORBIDDEN_HOST_RE.test(listing.repository)) {
      errors.push(
        `${file} [repository]: must point to a real public HTTPS repository. Hint: replace localhost/example URLs with your GitHub repo URL.`,
      );
    }
    if (listing.plugin_type === "compliance" && !listing.framework) {
      errors.push(
        `${file} [framework]: required for compliance marketplace listings. Hint: set 'framework' to match manifest.yaml.`,
      );
    }
    if (
      listing.plugin_type === "platform" &&
      (!listing.provides_evidence_types || listing.provides_evidence_types.length === 0)
    ) {
      errors.push(
        `${file} [provides_evidence_types]: required for platform marketplace listings. Hint: list at least one evidence type from manifest.yaml.`,
      );
    }

    const seenVersions = new Set<string>();
    const verifiedVersions = new Set<string>();
    for (const [idx, ver] of listing.versions.entries()) {
      const verPath = `versions[${idx}]`;
      if (seenVersions.has(ver.version)) {
        errors.push(
          `${file} [${verPath}.version]: duplicate version '${ver.version}'. Hint: keep only one entry per SemVer version.`,
        );
      }
      seenVersions.add(ver.version);
      if (FORBIDDEN_HOST_RE.test(ver.archive_url)) {
        errors.push(
          `${file} [${verPath}.archive_url]: uses a placeholder host. Hint: point to the GitHub release tarball URL for v${ver.version}.`,
        );
      }
      if (ver.verification.status === "verified") {
        if (!ver.verification.reviewed_by || !ver.verification.reviewed_at) {
          errors.push(
            `${file} [${verPath}.verification]: verified status requires 'reviewed_by' and 'reviewed_at'. Hint: fill both fields or set status to 'pending'.`,
          );
        } else {
          verifiedVersions.add(ver.version);
        }
      }
    }

    if (listing.latest_verified_version !== null) {
      if (!verifiedVersions.has(listing.latest_verified_version)) {
        errors.push(
          `${file} [latest_verified_version]: '${listing.latest_verified_version}' is not an active verified version. Hint: set it to a version with status 'verified' or null.`,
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
      const relListing = `plugins/${dirName}/listing.json`;
      if (!existsSync(listingPath)) {
        errors.push(
          `${relListing}: file not found. Hint: run 'sampati-sdk marketplace init ${dirName} <platform|compliance>'.`,
        );
        continue;
      }
      listingCount += 1;
      try {
        const obj = JSON.parse(readFileSync(listingPath, "utf8")) as MarketplaceListing;
        const rep = validateMarketplaceListing(obj, relListing);
        warnings.push(...rep.warnings.map((w) => `${dirName}: ${w}`));
        if (!rep.valid) {
          errors.push(...rep.errors);
        }
        if (obj.plugin_id !== dirName) {
          errors.push(
            `${relListing} [plugin_id]: '${obj.plugin_id}' does not match directory '${dirName}'. Hint: rename the folder or update 'plugin_id' so both match.`,
          );
        }
        if (obj.latest_verified_version) {
          verifiedPluginCount += 1;
        }
      } catch (err) {
        errors.push(
          `${relListing}: invalid JSON (${err instanceof Error ? err.message : String(err)}). Hint: check commas, quotes, and braces.`,
        );
      }
    }
  }

  if (!existsSync(registryPath)) {
    errors.push(
      "registry.json: file not found in marketplace directory. Hint: run 'sampati-sdk marketplace build'.",
    );
  } else if (errors.length === 0) {
    try {
      const expected = buildMarketplaceIndex(marketplaceRoot);
      const actual = JSON.parse(readFileSync(registryPath, "utf8")) as MarketplaceRegistry;
      const actualPlugins = JSON.stringify(actual.plugins);
      const expectedPlugins = JSON.stringify(expected.plugins);
      if (options.strictRegistryParity && actualPlugins !== expectedPlugins) {
        errors.push(
          "registry.json: out of sync with plugins/*/listing.json. Hint: run 'sampati-sdk marketplace build'.",
        );
      }
    } catch (err) {
      errors.push(
        `registry.json: invalid JSON (${err instanceof Error ? err.message : String(err)}). Hint: fix syntax or regenerate with 'sampati-sdk marketplace build'.`,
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
