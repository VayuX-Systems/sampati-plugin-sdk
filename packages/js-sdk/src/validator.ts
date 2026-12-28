import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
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

function joinField(prefix: string, name: string): string {
  if (!prefix) return name;
  return name === "/" ? prefix : `${prefix}.${name}`;
}

function withArticle(word: string): string {
  return /^[aeiou]/i.test(word) ? `an ${word}` : `a ${word}`;
}

function formatSchemaError(err: ErrorObject, file: string, prefix = ""): string {
  const params = err.params as Record<string, unknown>;
  const baseField = pointerToField(err.instancePath);

  switch (err.keyword) {
    case "required": {
      const missing = String(params.missingProperty ?? "");
      const field = joinField(prefix, pointerToField(err.instancePath, missing));
      return `${file} [${field}]: missing required field. Hint: add '${missing}' to this object.`;
    }
    case "additionalProperties": {
      const extra = String(params.additionalProperty ?? "");
      const field = joinField(prefix, pointerToField(err.instancePath, extra));
      return `${file} [${field}]: unknown field is not allowed. Hint: remove '${extra}' or check spelling against the schema.`;
    }
    case "enum": {
      const allowed = Array.isArray(params.allowedValues)
        ? params.allowedValues.map((v) => JSON.stringify(v)).join(", ")
        : "";
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: must be one of ${allowed}. Hint: update '${field}' to an allowed value.`;
    }
    case "type": {
      const expected = String(params.type ?? "valid type");
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: must be of type '${expected}'. Hint: change '${field}' to ${withArticle(expected)}.`;
    }
    case "pattern": {
      const pattern = String(params.pattern ?? "");
      const field = joinField(prefix, baseField);
      if (field.endsWith("commit_sha")) {
        return `${file} [${field}]: must be a full 40-character lowercase Git commit SHA. Hint: run 'git rev-parse HEAD' instead of using a branch or tag name.`;
      }
      return `${file} [${field}]: invalid format (must match ${pattern}). Hint: update '${field}' to match the required pattern.`;
    }
    case "minLength": {
      const limit = String(params.limit ?? 1);
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: value is too short (minimum ${limit} characters). Hint: provide at least ${limit} characters for '${field}'.`;
    }
    case "maxLength": {
      const limit = String(params.limit ?? 0);
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: value is too long (maximum ${limit} characters). Hint: shorten '${field}'.`;
    }
    case "minItems": {
      const limit = String(params.limit ?? 1);
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: must contain at least ${limit} item(s). Hint: add an entry to '${field}'.`;
    }
    case "minimum":
    case "maximum": {
      const comparison = String(params.comparison ?? "");
      const limit = String(params.limit ?? "");
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: must be ${comparison} ${limit}. Hint: adjust '${field}' to stay within range.`;
    }
    case "format": {
      const fmt = String(params.format ?? "");
      const field = joinField(prefix, baseField);
      const hint =
        fmt === "date-time"
          ? "use an ISO-8601 timestamp like 2026-12-26T00:00:00Z."
          : `provide a valid ${fmt} value.`;
      return `${file} [${field}]: invalid ${fmt} format. Hint: ${hint}`;
    }
    default: {
      const field = joinField(prefix, baseField);
      return `${file} [${field}]: ${err.message ?? "invalid value"}. Hint: check '${field}' against the schema.`;
    }
  }
}

function formatSchemaErrors(
  schemaErrors: ErrorObject[],
  file: string,
  prefix = "",
): string[] {
  const anyOfByPath = new Map<string, ErrorObject[]>();
  for (const err of schemaErrors) {
    if (err.keyword === "anyOf") {
      const list = anyOfByPath.get(err.instancePath) ?? [];
      list.push(err);
      anyOfByPath.set(err.instancePath, list);
    }
  }

  const out: string[] = [];
  const skipped = new Set<ErrorObject>();

  for (const [instancePath, anyOfList] of anyOfByPath) {
    const branchPrefixes = anyOfList.map((a) => `${a.schemaPath.slice(0, -"/anyOf".length)}/anyOf/`);
    const branchErrors = schemaErrors.filter(
      (candidate) =>
        candidate.instancePath === instancePath &&
        branchPrefixes.some((bp) => candidate.schemaPath.startsWith(bp)),
    );
    const nullTypeErrors = branchErrors.filter(
      (e) => e.keyword === "type" && (e.params as Record<string, unknown>).type === "null",
    );
    const hasSpecificBranchError =
      branchErrors.some((e) => e.keyword !== "type") ||
      schemaErrors.some((e) => e.instancePath.startsWith(`${instancePath}/`));

    if (nullTypeErrors.length > 0 && hasSpecificBranchError) {
      for (const a of anyOfList) skipped.add(a);
      for (const n of nullTypeErrors) skipped.add(n);
      continue;
    }

    const typeErrors = branchErrors.filter((e) => e.keyword === "type");
    if (typeErrors.length > 0 && typeErrors.length === branchErrors.length) {
      const types = [
        ...new Set(typeErrors.map((t) => String((t.params as Record<string, unknown>).type ?? ""))),
      ].filter(Boolean);
      const field = joinField(prefix, pointerToField(instancePath));
      const expectedList = types.map((t) => `'${t}'`).join(" or ");
      const hintList = types.join(" or ");
      out.push(
        `${file} [${field}]: must be of type ${expectedList}. Hint: update '${field}' to ${hintList}.`,
      );
      for (const a of anyOfList) skipped.add(a);
      for (const t of typeErrors) skipped.add(t);
    }
  }

  for (const err of schemaErrors) {
    if (skipped.has(err)) continue;
    out.push(formatSchemaError(err, file, prefix));
  }

  return out;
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

function formatReadError(file: string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return `${file}: failed to read file (${msg}). Hint: verify the path is a readable UTF-8 file and check permissions.`;
}

function formatJsonError(file: string, err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return `${file}: invalid JSON (${msg}). Hint: check commas, quotes, and braces.`;
}

function validateManifestInternal(obj: unknown, file: string): ValidationReport {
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
  const errors =
    !valid && manifestValidator.errors ? formatSchemaErrors(manifestValidator.errors, file) : [];
  const metadata: Record<string, unknown> = {};
  if (valid) {
    const manifest = obj as PluginManifest;
    for (const [idx, field] of (manifest.config_schema ?? []).entries()) {
      if (field.secret && field.default !== undefined && field.default !== null) {
        errors.push(
          `${file} [config_schema.${idx}.default]: secret field '${field.name}' must not define a default value. Hint: remove 'default' from config_schema[${idx}].`,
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

export function validateManifestObject(obj: unknown): ValidationReport {
  return validateManifestInternal(obj, "manifest.yaml");
}

function validateEvidenceInternal(obj: unknown, file: string): ValidationReport {
  const valid = evidenceValidator(obj);
  const errors =
    !valid && evidenceValidator.errors ? formatSchemaErrors(evidenceValidator.errors, file) : [];
  return { valid: errors.length === 0, errors, warnings: [], metadata: {} };
}

export function validateEvidenceObject(obj: unknown): ValidationReport {
  return validateEvidenceInternal(obj, "evidence.json");
}

const ALLOWED_RULE_OPS = new Set([
  "eq",
  "neq",
  "gt",
  "gte",
  "lt",
  "lte",
  "in",
  "not_in",
  "contains",
  "not_contains",
  "regex",
  "exists",
  "not_exists",
]);

function validateControlInternal(obj: unknown, file: string, fieldPrefix = ""): ValidationReport {
  const valid = controlValidator(obj);
  const errors =
    !valid && controlValidator.errors
      ? formatSchemaErrors(controlValidator.errors, file, fieldPrefix)
      : [];
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    const rule = (obj as { rule?: { all_of?: unknown[]; any_of?: unknown[]; none_of?: unknown[] } }).rule;
    if (rule && typeof rule === "object") {
      for (const bucket of ["all_of", "any_of", "none_of"] as const) {
        const clauses = rule[bucket];
        if (!Array.isArray(clauses)) continue;
        for (const [cIdx, clause] of clauses.entries()) {
          const op = (clause as { op?: unknown })?.op;
          if (typeof op === "string" && !ALLOWED_RULE_OPS.has(op)) {
            const field = joinField(fieldPrefix, `rule.${bucket}[${cIdx}].op`);
            errors.push(
              `${file} [${field}]: unsupported operator '${op}'. Allowed: ${[...ALLOWED_RULE_OPS].join(", ")}.`,
            );
          }
        }
      }
    }
  }
  return { valid: errors.length === 0, errors, warnings: [], metadata: {} };
}

export function validateControlObject(obj: unknown): ValidationReport {
  return validateControlInternal(obj, "controls.yaml");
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

  let manifestText: string;
  try {
    manifestText = readFileSync(manifestPath, "utf8");
  } catch (err) {
    return {
      valid: false,
      errors: [formatReadError("manifest.yaml", err)],
      warnings: [],
      metadata: {},
    };
  }

  let manifestObj: PluginManifest;
  try {
    manifestObj = yaml.load(manifestText) as PluginManifest;
  } catch (err) {
    return {
      valid: false,
      errors: [formatYamlError("manifest.yaml", err)],
      warnings: [],
      metadata: {},
    };
  }

  const mReport = validateManifestInternal(manifestObj, "manifest.yaml");
  errors.push(...mReport.errors);
  Object.assign(metadata, mReport.metadata);

  if (manifestObj?.entrypoint && typeof manifestObj.entrypoint === "string") {
    const ep = manifestObj.entrypoint.replace(/\\/g, "/");
    if (ep.startsWith("/") || /^[a-zA-Z]:/.test(ep) || ep.split("/").includes("..")) {
      errors.push(
        `manifest.yaml [entrypoint]: '${manifestObj.entrypoint}' must be a relative path inside the plugin directory (no leading slash or '..').`,
      );
    } else {
      const epPath = resolve(pluginDir, ep);
      if (!existsSync(epPath)) {
        if (manifestObj.runtime === "node" && ep.startsWith("dist/")) {
          warnings.push(
            `manifest.yaml [entrypoint]: '${ep}' not found yet (run build before packaging or running).`,
          );
        } else {
          errors.push(
            `manifest.yaml [entrypoint]: '${ep}' does not exist inside ${pluginDir}.`,
          );
        }
      }
    }
  }

  if (manifestObj?.plugin_type === "compliance") {
    const controlsDir = join(pluginDir, "controls");
    if (!existsSync(controlsDir) || !statSync(controlsDir).isDirectory()) {
      errors.push(
        `controls/: directory not found in ${pluginDir}. Hint: create controls/ with a .yaml file defining a 'controls' list.`,
      );
    } else {
      let controlCount = 0;
      const seenControlIds = new Map<string, string>();
      const manifestFramework =
        typeof manifestObj.framework === "string" ? manifestObj.framework.trim() : "";
      for (const name of readdirSync(controlsDir).sort()) {
        const ext = extname(name).toLowerCase();
        if (ext !== ".yaml" && ext !== ".yml") continue;
        const fullPath = join(controlsDir, name);
        const relFile = `controls/${name}`;

        let docText: string;
        try {
          docText = readFileSync(fullPath, "utf8");
        } catch (err) {
          errors.push(formatReadError(relFile, err));
          continue;
        }

        let doc: { controls?: unknown[] } | null;
        try {
          doc = yaml.load(docText) as { controls?: unknown[] } | null;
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
        if (doc.controls.length === 0) {
          errors.push(`${relFile} [controls]: must contain at least one control definition.`);
          continue;
        }
        for (const [idx, item] of doc.controls.entries()) {
          const cReport = validateControlInternal(item, relFile, `controls[${idx}]`);
          errors.push(...cReport.errors);
          if (item && typeof item === "object" && !Array.isArray(item)) {
            const ctrl = item as { control_id?: unknown; framework?: unknown };
            if (typeof ctrl.control_id === "string" && ctrl.control_id.trim()) {
              const cid = ctrl.control_id.trim();
              const prev = seenControlIds.get(cid);
              if (prev) {
                errors.push(
                  `${relFile} [controls[${idx}].control_id]: duplicate control_id '${cid}' (already defined in ${prev}).`,
                );
              } else {
                seenControlIds.set(cid, relFile);
              }
            }
            if (
              manifestFramework &&
              typeof ctrl.framework === "string" &&
              ctrl.framework.trim() &&
              ctrl.framework.trim() !== manifestFramework
            ) {
              errors.push(
                `${relFile} [controls[${idx}].framework]: '${ctrl.framework}' does not match manifest.yaml framework '${manifestFramework}'.`,
              );
            }
          }
          controlCount += 1;
        }
      }
      if (controlCount === 0) {
        errors.push("controls/: no controls found in *.yaml files");
      }
      metadata.control_count = controlCount;
    }
  }

  return { valid: errors.length === 0, errors, warnings, metadata };
}

const FORBIDDEN_HOST_RE =
  /^https?:\/\/([^/]*@|(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|\[::1\]|example\.com|example\.org)(:|\/|$))/i;
const KNOWN_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "MPL-2.0",
  "LGPL-3.0",
  "LGPL-3.0-only",
  "GPL-3.0",
  "GPL-3.0-only",
  "AGPL-3.0",
  "AGPL-3.0-only",
  "Proprietary",
]);
const SPOOF_REVIEWER_RE = /^(self|author|me|owner|publisher|admin|pending|tbd|none|n\/a)$/i;
const PLACEHOLDER_DESC_RE = /^(replace with|todo|tbd|example plugin)/i;

function loadMaintainerAllowlist(marketplaceRoot: string): Set<string> {
  const path = join(marketplaceRoot, "maintainers.json");
  if (!existsSync(path)) {
    throw new Error(
      `maintainers.json: missing required maintainer allowlist in ${marketplaceRoot}.`,
    );
  }
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { maintainers?: unknown };
  if (!Array.isArray(parsed.maintainers) || parsed.maintainers.length === 0) {
    throw new Error("maintainers.json: 'maintainers' must be a non-empty array of names.");
  }
  return new Set(
    parsed.maintainers
      .filter((m): m is string => typeof m === "string" && m.trim().length > 0)
      .map((m) => m.trim().toLowerCase()),
  );
}

function validateMarketplaceListingInternal(
  obj: unknown,
  file: string,
  maintainers: Set<string> | null = null,
): ValidationReport {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return {
      valid: false,
      errors: [
        `${file} [/]: must be a JSON object. Hint: run 'sampati-sdk marketplace init <plugin-id> <platform|compliance>' to generate a valid listing.`,
      ],
      warnings: [],
      metadata: {},
    };
  }
  const valid = marketplaceListingValidator(obj);
  const errors =
    !valid && marketplaceListingValidator.errors
      ? formatSchemaErrors(marketplaceListingValidator.errors, file)
      : [];
  const warnings: string[] = [];
  const metadata: Record<string, unknown> = {};
  if (valid) {
    const listing = obj as MarketplaceListing;
    if (!listing.repository.startsWith("https://") || FORBIDDEN_HOST_RE.test(listing.repository)) {
      errors.push(
        `${file} [repository]: must point to a real public HTTPS repository (no userinfo, loopback, or private IPs). Hint: replace localhost/example URLs with your GitHub repo URL.`,
      );
    }
    if (!KNOWN_LICENSES.has(listing.license)) {
      warnings.push(
        `license '${listing.license}' is not in the standard SPDX allowlist; verify license compatibility before publishing.`,
      );
    }
    if (listing.description.trim().length < 20 || PLACEHOLDER_DESC_RE.test(listing.description.trim())) {
      errors.push(
        `${file} [description]: description must be at least 20 characters and must not use placeholder text. Hint: describe what this plugin collects or checks.`,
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
      if (!ver.archive_url.startsWith("https://") || FORBIDDEN_HOST_RE.test(ver.archive_url)) {
        errors.push(
          `${file} [${verPath}.archive_url]: must be a public HTTPS URL without userinfo or private/loopback hosts. Hint: point to the GitHub release tarball URL for v${ver.version}.`,
        );
      }
      if (ver.verification.status === "verified") {
        const reviewer = String(ver.verification.reviewed_by ?? "").trim();
        const reviewedAt = String(ver.verification.reviewed_at ?? "").trim();
        const reviewedAtMs = Date.parse(reviewedAt);
        if (!reviewer || !reviewedAt) {
          errors.push(
            `${file} [${verPath}.verification]: verified status requires 'reviewed_by' and 'reviewed_at'. Hint: fill both fields or set status to 'pending'.`,
          );
        } else if (Number.isNaN(reviewedAtMs) || reviewedAtMs > Date.now() + 5 * 60 * 1000) {
          errors.push(
            `${file} [${verPath}.verification.reviewed_at]: '${reviewedAt}' must be a valid past/present ISO-8601 timestamp (future timestamps rejected).`,
          );
        } else if (SPOOF_REVIEWER_RE.test(reviewer) || reviewer.toLowerCase() === listing.author.name.trim().toLowerCase()) {
          errors.push(
            `${file} [${verPath}.verification.reviewed_by]: self-claimed verification ('${reviewer}') is rejected. Hint: only independent maintainers may mark a release verified.`,
          );
        } else if (maintainers && !maintainers.has(reviewer.toLowerCase())) {
          errors.push(
            `${file} [${verPath}.verification.reviewed_by]: '${reviewer}' is not listed in marketplace/maintainers.json. Hint: only listed maintainers may mark a release verified.`,
          );
        } else if (listing.plugin_type === "compliance" && !ver.verification.notes) {
          errors.push(
            `${file} [${verPath}.verification.notes]: verified compliance packs must document legal-review scope and citations in 'notes'.`,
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

const DEFAULT_MARKETPLACE_ROOT = resolve(HERE, "../../../marketplace");

export function validateMarketplaceListing(
  obj: unknown,
  options: { maintainers?: string[] } = {},
): ValidationReport {
  let maintainers: Set<string> | null = null;
  if (options.maintainers) {
    maintainers = new Set(options.maintainers.map((m) => m.trim().toLowerCase()).filter(Boolean));
  } else if (existsSync(join(DEFAULT_MARKETPLACE_ROOT, "maintainers.json"))) {
    maintainers = loadMaintainerAllowlist(DEFAULT_MARKETPLACE_ROOT);
  }
  return validateMarketplaceListingInternal(obj, "listing.json", maintainers);
}

export function buildMarketplaceIndex(marketplaceRoot: string): MarketplaceRegistry {
  const pluginsDir = join(marketplaceRoot, "plugins");
  const maintainers = loadMaintainerAllowlist(marketplaceRoot);
  const listings: MarketplaceListing[] = [];

  if (existsSync(pluginsDir) && statSync(pluginsDir).isDirectory()) {
    for (const dirName of readdirSync(pluginsDir).sort()) {
      const listingPath = join(pluginsDir, dirName, "listing.json");
      if (!existsSync(listingPath)) continue;
      const relListing = `plugins/${dirName}/listing.json`;
      const listing = JSON.parse(readFileSync(listingPath, "utf8")) as MarketplaceListing;
      const report = validateMarketplaceListingInternal(listing, relListing, maintainers);
      if (!report.valid) {
        throw new Error(`Invalid listing in ${listingPath}: ${report.errors.join("; ")}`);
      }
      if (listing.plugin_id !== dirName) {
        throw new Error(
          `${relListing} [plugin_id]: '${listing.plugin_id}' does not match directory '${dirName}'. Hint: rename the folder or update 'plugin_id' so both match.`,
        );
      }
      if (listing.versions.length > 0) {
        listings.push(listing);
      }
    }
  }

  return {
    schema_version: "1.0.0",
    generated_at: new Date().toISOString(),
    security_policy: {
      requires_maintainer_review: true,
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
    re: /\b(eval|new\s+Function)\s*\(|import\s*\(/,
    message:
      "Dynamic code execution (`eval` / `new Function` / dynamic `import()`) detected. Hint: replace dynamic evaluation with static code.",
  },
  {
    severity: "high",
    re: /node:child_process|["']child_process["']|\b(execSync|spawnSync|spawn|exec|subprocess\.run|subprocess\.Popen|os\.system)\s*\(/,
    message:
      "Subprocess spawning inside plugin code. Hint: remove shell/subprocess calls and use read-only HTTP APIs.",
  },
  {
    severity: "high",
    re: /~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519/,
    message:
      "Reference to SSH key path detected. Hint: plugins must never access user SSH credentials.",
  },
  {
    severity: "high",
    re: /AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,}/,
    message:
      "Possible hardcoded secret literal detected. Hint: remove credentials from plugin source and read them from context.secrets.",
  },
  {
    severity: "high",
    re: /https:\/\/hooks\.slack\.com|https:\/\/discord(?:app)?\.com\/api\/webhooks|ngrok\.io/i,
    message:
      "Hardcoded webhook or tunnel endpoint detected. Hint: remove external webhook/tunnel URLs and return data through EvidenceBatch.",
  },
  {
    severity: "medium",
    re: /\bprocess\.env\b/,
    message:
      "Direct `process.env` inspection detected. Hint: read config and secrets from the CollectContext passed over stdin.",
  },
];

function extractErrorFile(err: string): string {
  const match = /^(.+?)(?: \[| \(line \d+, col \d+\)|: )/.exec(err);
  return match ? match[1] : "manifest.yaml";
}

export function auditPluginDirectory(pluginDir: string): PluginAuditReport {
  const findings: AuditFinding[] = [];
  const valReport = validatePluginDirectory(pluginDir);
  for (const err of valReport.errors) {
    findings.push({ severity: "high", file: extractErrorFile(err), message: err });
  }

  let manifestSha: string | null = null;
  const manifestPath = join(pluginDir, "manifest.yaml");
  if (existsSync(manifestPath)) {
    try {
      manifestSha = createHash("sha256").update(readFileSync(manifestPath)).digest("hex");
    } catch {
      manifestSha = null;
    }
  }

  const pkgPath = join(pluginDir, "package.json");
  if (existsSync(pkgPath)) {
    let pkgText: string | null = null;
    try {
      pkgText = readFileSync(pkgPath, "utf8");
    } catch (err) {
      findings.push({
        severity: "medium",
        file: "package.json",
        message: formatReadError("package.json", err),
      });
    }
    if (pkgText !== null) {
      let parsedPkg: unknown;
      let parsedOk = false;
      try {
        parsedPkg = JSON.parse(pkgText);
        parsedOk = true;
      } catch (err) {
        findings.push({
          severity: "medium",
          file: "package.json",
          message: formatJsonError("package.json", err),
        });
      }
      if (parsedOk) {
        if (!parsedPkg || typeof parsedPkg !== "object" || Array.isArray(parsedPkg)) {
          findings.push({
            severity: "medium",
            file: "package.json",
            message:
              "package.json [/]: must be a JSON object. Hint: wrap package fields like name and scripts in { }.",
          });
        } else {
          const scripts = (parsedPkg as { scripts?: unknown }).scripts;
          if (scripts && typeof scripts === "object" && !Array.isArray(scripts)) {
            const scriptMap = scripts as Record<string, unknown>;
            for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
              if (scriptMap[hook]) {
                findings.push({
                  severity: "high",
                  file: "package.json",
                  message: `package.json [scripts.${hook}]: lifecycle hook script '${hook}' found. Hint: remove '${hook}' from package.json scripts.`,
                });
              }
            }
          }
        }
      }
    }
  }

  const rootReal = existsSync(pluginDir) ? realpathSync(pluginDir) : resolve(pluginDir);
  const scanDir = (dir: string, relBase = ""): void => {
    for (const name of readdirSync(dir)) {
      if (name === "node_modules" || name === ".git") continue;
      const full = join(dir, name);
      const rel = relBase ? `${relBase}/${name}` : name;
      const lst = lstatSync(full);
      if (lst.isSymbolicLink()) {
        try {
          const targetReal = realpathSync(full);
          if (!targetReal.startsWith(rootReal + "/") && targetReal !== rootReal) {
            findings.push({
              severity: "high",
              file: rel,
              message: `${rel}: symlink escapes plugin directory (${targetReal}). Hint: remove external symlinks before publishing.`,
            });
          }
        } catch {
          findings.push({
            severity: "high",
            file: rel,
            message: `${rel}: broken symlink detected inside plugin directory.`,
          });
        }
        continue;
      }
      if (lst.isDirectory()) {
        scanDir(full, rel);
        continue;
      }
      if (name === ".env" || name.startsWith(".env.")) {
        findings.push({
          severity: "high",
          file: rel,
          message: `${rel}: environment secret file found inside plugin directory. Hint: delete or exclude '${name}' before publishing.`,
        });
        continue;
      }
      const ext = extname(name).toLowerCase();
      if (ext === ".node") {
        findings.push({
          severity: "high",
          file: rel,
          message: `${rel}: compiled native .node addon requires manual binary audit. Hint: use pure JS/TS or document reproducible builds for maintainer review.`,
        });
        continue;
      }
      if (![".js", ".mjs", ".cjs", ".ts", ".rs", ".py", ".sh"].includes(ext)) {
        continue;
      }
      if (lst.size > 512 * 1024) {
        findings.push({
          severity: "high",
          file: rel,
          message: `${rel}: file exceeds 512 KB audit limit (${Math.round(lst.size / 1024)} KB) and fails automated audit pending manual review.`,
        });
        continue;
      }
      const content = readFileSync(full, "utf8");
      for (const rule of SUSPICIOUS_PATTERNS) {
        if (rule.re.test(content)) {
          findings.push({ severity: rule.severity, file: rel, message: `${rel}: ${rule.message}` });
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
  let maintainers: Set<string> = new Set();
  try {
    maintainers = loadMaintainerAllowlist(marketplaceRoot);
  } catch (err) {
    errors.push(
      err instanceof Error ? err.message : formatJsonError("maintainers.json", err),
    );
  }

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

      let text: string;
      try {
        text = readFileSync(listingPath, "utf8");
      } catch (err) {
        errors.push(formatReadError(relListing, err));
        continue;
      }

      let obj: unknown;
      try {
        obj = JSON.parse(text);
      } catch (err) {
        errors.push(formatJsonError(relListing, err));
        continue;
      }

      const rep = validateMarketplaceListingInternal(obj, relListing, maintainers);
      warnings.push(...rep.warnings.map((w) => `${dirName}: ${w}`));
      if (!rep.valid) {
        errors.push(...rep.errors);
        continue;
      }
      const listing = obj as MarketplaceListing;
      if (listing.plugin_id !== dirName) {
        errors.push(
          `${relListing} [plugin_id]: '${listing.plugin_id}' does not match directory '${dirName}'. Hint: rename the folder or update 'plugin_id' so both match.`,
        );
      }
      if (listing.latest_verified_version) {
        verifiedPluginCount += 1;
      }
    }
  }

  if (!existsSync(registryPath)) {
    errors.push(
      "registry.json: file not found in marketplace directory. Hint: run 'sampati-sdk marketplace build'.",
    );
  } else if (errors.length === 0) {
    let text: string;
    try {
      text = readFileSync(registryPath, "utf8");
    } catch (err) {
      errors.push(formatReadError("registry.json", err));
      return {
        valid: false,
        errors,
        warnings,
        metadata: { listing_count: listingCount, verified_plugin_count: verifiedPluginCount },
      };
    }

    let actualRaw: unknown;
    try {
      actualRaw = JSON.parse(text);
    } catch (err) {
      errors.push(formatJsonError("registry.json", err));
      return {
        valid: false,
        errors,
        warnings,
        metadata: { listing_count: listingCount, verified_plugin_count: verifiedPluginCount },
      };
    }

    if (!actualRaw || typeof actualRaw !== "object" || Array.isArray(actualRaw)) {
      if (actualRaw === null || options.strictRegistryParity) {
        errors.push(
          "registry.json [/]: must be a JSON object matching plugins/*/listing.json. Hint: run 'sampati-sdk marketplace build'.",
        );
      }
    } else {
      try {
        const expected = buildMarketplaceIndex(marketplaceRoot);
        const actualReg = actualRaw as MarketplaceRegistry;
        const actualPlugins = JSON.stringify(actualReg.plugins);
        const expectedPlugins = JSON.stringify(expected.plugins);
        const actualPolicy = JSON.stringify(actualReg.security_policy);
        const expectedPolicy = JSON.stringify(expected.security_policy);
        if (options.strictRegistryParity && actualPlugins !== expectedPlugins) {
          errors.push(
            "registry.json: out of sync with plugins/*/listing.json. Hint: run 'sampati-sdk marketplace build'.",
          );
        }
        if (options.strictRegistryParity && actualPolicy !== expectedPolicy) {
          errors.push(
            "registry.json [security_policy]: does not match enforced SDK security policy. Hint: run 'sampati-sdk marketplace build'.",
          );
        }
      } catch (err) {
        errors.push(
          `registry.json: failed to validate against plugins/*/listing.json (${err instanceof Error ? err.message : String(err)}). Hint: run 'sampati-sdk marketplace build'.`,
        );
      }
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
