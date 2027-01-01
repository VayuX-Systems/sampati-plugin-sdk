import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020, { type ErrorObject } from "ajv/dist/2020.js";
import yaml from "js-yaml";
import {
  validateAllowedHosts,
  validatePublicHttpsUrl,
} from "./security.js";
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
// Format assertions are annotations unless registered: register email so
// the listing schema's `format: "email"` on author.contact actually bites.
// Linear check, no backtracking regex on untrusted input.
function isValidEmail(value: string): boolean {
  const at = value.indexOf("@");
  if (at <= 0 || at !== value.lastIndexOf("@")) return false;
  const domain = value.slice(at + 1);
  return (
    !/\s/.test(value) &&
    domain.includes(".") &&
    !domain.startsWith(".") &&
    !domain.endsWith(".") &&
    domain.split(".").every((label) => label.length > 0)
  );
}
ajv.addFormat("email", {
  type: "string",
  validate: isValidEmail,
});

const manifestValidator = ajv.compile(loadSchema("plugin-manifest.v1.schema.json"));
const evidenceValidator = ajv.compile(loadSchema("evidence-record.v1.schema.json"));
const controlValidator = ajv.compile(loadSchema("control-definition.v1.schema.json"));
const marketplaceListingValidator = ajv.compile(loadSchema("marketplace-listing.v1.schema.json"));
const controlMappingValidator = ajv.compile(loadSchema("control-mapping.v1.schema.json"));

/**
 * Options for validators that check common-control declarations.
 *
 * `knownCommonControlIds` is the registry of common-control IDs that
 * actually exist (the definition set lives with the product, not in this
 * SDK, so the SDK does not hardcode the catalogue). When it is supplied,
 * every declared ID must be in it. When it is omitted, declared IDs are
 * still checked for format and duplicates.
 */
export interface CommonControlValidationOptions {
  knownCommonControlIds?: Iterable<string>;
}

const COMMON_CONTROL_ID_RE = /^[A-Z]{2,4}-[0-9]{2,}$/;

function knownIdSet(
  options?: CommonControlValidationOptions,
): Set<string> | null {
  if (!options || options.knownCommonControlIds === undefined) return null;
  return new Set(options.knownCommonControlIds);
}

function checkCommonControlId(
  id: unknown,
  file: string,
  field: string,
  known: Set<string> | null,
  errors: string[],
): void {
  if (typeof id !== "string" || !COMMON_CONTROL_ID_RE.test(id)) {
    errors.push(
      `${file} [${field}]: '${String(id)}' is not a valid common control ID. Hint: use the category prefix and number from the common-control list, for example 'IAM-07' (uppercase letters, a hyphen, then at least two digits).`,
    );
    return;
  }
  if (known && !known.has(id)) {
    errors.push(
      `${file} [${field}]: '${id}' is not a known common control ID. Hint: check the spelling against the common-control list, or update the list this plugin declares against if the control was added recently.`,
    );
  }
}

function checkCommonControlIdList(
  ids: unknown,
  file: string,
  field: string,
  known: Set<string> | null,
  errors: string[],
): void {
  if (ids === undefined) return;
  if (!Array.isArray(ids)) {
    errors.push(
      `${file} [${field}]: must be a list of common control IDs, for example ["IAM-07", "LOG-02"].`,
    );
    return;
  }
  const seen = new Set<string>();
  for (const [idx, id] of ids.entries()) {
    checkCommonControlId(id, file, `${field}.${idx}`, known, errors);
    if (typeof id === "string") {
      if (seen.has(id)) {
        errors.push(
          `${file} [${field}]: duplicate common control ID '${id}'. Hint: list each common control once.`,
        );
      }
      seen.add(id);
    }
  }
}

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

/**
 * Validate `provides_controls`: entry ids unique, id/title present, and
 * any declared `common_control_id` well-formed. An ID that is not in the
 * known list is a warning, not an error — auto-mapping adds new controls
 * to the catalogue with the plugin as source, so the SDK must not block
 * a plugin for bringing a control the catalogue does not have yet.
 */
function checkProvidesControls(
  entries: unknown,
  file: string,
  known: Set<string> | null,
  errors: string[],
  warnings: string[],
): void {
  if (entries === undefined) return;
  if (!Array.isArray(entries)) {
    errors.push(
      `${file} [provides_controls]: must be a list of declared controls, for example [{ id: "mfa", title: "Admin MFA enforced" }].`,
    );
    return;
  }
  const seen = new Set<string>();
  for (const [idx, entry] of entries.entries()) {
    const e = (entry ?? {}) as Record<string, unknown>;
    const id = typeof e.id === "string" ? e.id : "";
    const title = typeof e.title === "string" ? e.title : "";
    if (id.trim() === "" || title.trim() === "") {
      errors.push(
        `${file} [provides_controls.${idx}]: each declared control needs a non-empty 'id' and 'title'.`,
      );
      continue;
    }
    if (seen.has(id)) {
      errors.push(
        `${file} [provides_controls]: duplicate control id '${id}'. Hint: give each declared control its own id.`,
      );
    }
    seen.add(id);
    if (e.common_control_id !== undefined && e.common_control_id !== null) {
      const ccId = e.common_control_id;
      if (typeof ccId !== "string" || !COMMON_CONTROL_ID_RE.test(ccId)) {
        errors.push(
          `${file} [provides_controls.${idx}.common_control_id]: '${String(ccId)}' is not a valid common control ID. Hint: use the category prefix and number from the common-control list, for example 'IAM-07'.`,
        );
      } else if (known && !known.has(ccId)) {
        warnings.push(
          `${file} [provides_controls.${idx}.common_control_id]: '${ccId}' is not in the known common-control list yet; on install it will be added to the catalogue with this plugin as its source.`,
        );
      }
    }
  }
}

function validateManifestInternal(
  obj: unknown,
  file: string,
  options?: CommonControlValidationOptions,
): ValidationReport {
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
  const warnings: string[] = [];
  {
    // Semantic checks run even when schema validation already failed, so
    // security-relevant rejections (read_only:false, bad allowed_hosts)
    // always carry a clear, specific message.
    const manifest = obj as PluginManifest;
    for (const [idx, perm] of (manifest.permissions ?? []).entries()) {
      if (perm?.read_only === false) {
        errors.push(
          `${file} [permissions.${idx}.read_only]: read_only:false is rejected; Sampati v1 plugins are read-only. Hint: request a read-only scope or split write access into a separate, explicitly approved integration.`,
        );
      }
      const scope = typeof perm?.scope === "string" ? perm.scope : "";
      if (scope && /(^|[:._/-])(write|delete|admin|full[_-]?access|manage|create|update|remove)([:._/-]|$)/i.test(scope) && !/read/i.test(scope)) {
        errors.push(
          `${file} [permissions.${idx}.scope]: scope '${scope}' looks like a write/admin scope; only read-only scopes are allowed.`,
        );
      }
      if (/^(network|http|https|egress|outbound)([:._/-]|$)/i.test(scope)) {
        if (!manifest.allowed_hosts || manifest.allowed_hosts.length === 0) {
          errors.push(
            `${file} [allowed_hosts]: network permission '${scope}' requires allowed_hosts with specific hostnames (e.g. ["api.example.com"]). Add the exact hosts this plugin contacts; '*' is not allowed.`,
          );
        }
      }
    }
    if (manifest.allowed_hosts !== undefined) {
      if (!Array.isArray(manifest.allowed_hosts)) {
        errors.push(`${file} [allowed_hosts]: must be an array of hostnames.`);
      } else {
        for (const err of validateAllowedHosts(manifest.allowed_hosts)) {
          errors.push(`${file} [allowed_hosts]: ${err}.`);
        }
      }
    }
    if (manifest.homepage !== undefined && manifest.homepage !== null) {
      if (
        typeof manifest.homepage !== "string" ||
        validatePublicHttpsUrl(manifest.homepage, "homepage") !== null
      ) {
        errors.push(
          `${file} [homepage]: must be a public HTTPS URL without userinfo or private/loopback hosts. Hint: point to the public project page, or remove 'homepage'.`,
        );
      }
    }
    for (const field of ["provides_evidence_types", "requires_evidence_types"] as const) {
      const list = manifest[field];
      if (Array.isArray(list) && new Set(list).size !== list.length) {
        errors.push(`${file} [${field}]: duplicate evidence types are not allowed.`);
      }
    }
    checkProvidesControls(
      manifest.provides_controls,
      file,
      knownIdSet(options),
      errors,
      warnings,
    );
    checkCommonControlIdList(
      manifest.provides_common_controls,
      file,
      "provides_common_controls",
      knownIdSet(options),
      errors,
    );
    if (manifest.mapping_file !== undefined && manifest.mapping_file !== null) {
      const mappingFile = manifest.mapping_file;
      if (
        typeof mappingFile !== "string" ||
        mappingFile.startsWith("/") ||
        /^[a-zA-Z]:/.test(mappingFile) ||
        mappingFile.includes("://") ||
        mappingFile.replace(/\\/g, "/").split("/").includes("..") ||
        !/\.(yaml|yml|json)$/i.test(mappingFile)
      ) {
        errors.push(
          `${file} [mapping_file]: '${String(mappingFile)}' must be a relative .yaml, .yml or .json path inside the plugin directory (no leading slash or '..'), for example 'mappings.yaml'.`,
        );
      }
      if (manifest.plugin_type !== undefined && manifest.plugin_type !== "compliance") {
        errors.push(
          `${file} [mapping_file]: only compliance packs can declare a mapping_file, because it maps the pack's own controls to common controls. Hint: remove 'mapping_file', or declare 'provides_common_controls' if this plugin collects evidence.`,
        );
      }
    }
    if (
      manifest.common_controls_version !== undefined &&
      manifest.common_controls_version !== null &&
      (typeof manifest.common_controls_version !== "string" ||
        manifest.common_controls_version.trim() === "")
    ) {
      errors.push(
        `${file} [common_controls_version]: must be a non-empty version range, for example '>=1.0.0', or be removed.`,
      );
    }
  }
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
    if (manifest.provides_common_controls !== undefined) {
      metadata.provides_common_controls = manifest.provides_common_controls;
    }
    if (manifest.mapping_file !== undefined && manifest.mapping_file !== null) {
      metadata.mapping_file = manifest.mapping_file;
    }
    if (manifest.provides_controls !== undefined) {
      metadata.provides_controls = manifest.provides_controls;
    }
  }
  return { valid: errors.length === 0, errors, warnings, metadata };
}

export function validateManifestObject(
  obj: unknown,
  options?: CommonControlValidationOptions,
): ValidationReport {
  return validateManifestInternal(obj, "manifest.yaml", options);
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

export function validatePluginDirectory(
  pluginDir: string,
  options?: CommonControlValidationOptions,
): ValidationReport {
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

  const mReport = validateManifestInternal(manifestObj, "manifest.yaml", options);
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
      if (existsSync(epPath)) {
        try {
          const rootReal = realpathSync(pluginDir);
          const epReal = realpathSync(epPath);
          if (epReal !== rootReal && !epReal.startsWith(rootReal + sep)) {
            errors.push(
              `manifest.yaml [entrypoint]: '${ep}' resolves outside the plugin directory (symlink escape).`,
            );
          }
        } catch {
          errors.push(`manifest.yaml [entrypoint]: '${ep}' is a broken symlink.`);
        }
      }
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

  const seenControlIds = new Map<string, string>();
  if (manifestObj?.plugin_type === "compliance") {
    const controlsDir = join(pluginDir, "controls");
    if (!existsSync(controlsDir) || !statSync(controlsDir).isDirectory()) {
      errors.push(
        `controls/: directory not found in ${pluginDir}. Hint: create controls/ with a .yaml file defining a 'controls' list.`,
      );
    } else {
      let controlCount = 0;
      const usedEvidenceTypes = new Set<string>();
      const manifestFramework =
        typeof manifestObj.framework === "string" ? manifestObj.framework.trim() : "";
      // Recurse into nested controls/ subdirectories: controls in subfolders
      // are validated and counted, never silently skipped.
      const controlFiles: string[] = [];
      const collectControlFiles = (dir: string, relBase: string): void => {
        for (const name of readdirSync(dir).sort()) {
          const full = join(dir, name);
          const rel = relBase ? `${relBase}/${name}` : name;
          const lst = lstatSync(full);
          if (lst.isSymbolicLink()) {
            errors.push(`controls/${rel}: symlinks under controls/ are not allowed.`);
            continue;
          }
          if (lst.isDirectory()) {
            collectControlFiles(full, rel);
            continue;
          }
          const ext = extname(name).toLowerCase();
          if (ext === ".yaml" || ext === ".yml") controlFiles.push(rel);
        }
      };
      collectControlFiles(controlsDir, "");
      for (const relName of controlFiles) {
        const fullPath = join(controlsDir, relName);
        const relFile = `controls/${relName}`;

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
            const declaredEvidence = new Set(manifestObj.requires_evidence_types ?? []);
            const ctrlFull = item as {
              requires?: unknown;
              manual_evidence?: { accepted_types?: unknown } | null;
            };
            const referenced: string[] = [];
            if (Array.isArray(ctrlFull.requires)) {
              referenced.push(...ctrlFull.requires.filter((r): r is string => typeof r === "string"));
            }
            if (Array.isArray(ctrlFull.manual_evidence?.accepted_types)) {
              referenced.push(
                ...ctrlFull.manual_evidence.accepted_types.filter(
                  (r): r is string => typeof r === "string",
                ),
              );
            }
            for (const evidenceType of referenced) {
              usedEvidenceTypes.add(evidenceType);
              if (!declaredEvidence.has(evidenceType)) {
                errors.push(
                  `${relFile} [controls[${idx}].requires]: evidence type '${evidenceType}' is not declared in manifest.yaml requires_evidence_types. Hint: declare it in the manifest or fix the control.`,
                );
              }
            }
          }
          controlCount += 1;
        }
      }
      if (controlCount === 0) {
        errors.push("controls/: no controls found in *.yaml files");
      }
      for (const declared of manifestObj.requires_evidence_types ?? []) {
        if (!usedEvidenceTypes.has(declared)) {
          warnings.push(
            `manifest.yaml [requires_evidence_types]: '${declared}' is declared but not used by any control.`,
          );
        }
      }
      metadata.control_count = controlCount;
      metadata.controls_validated = controlCount;
    }
  }

  // A declared mapping_file must exist inside the plugin directory and
  // every entry must point at a real control in this pack and a valid
  // common control. Packs without a mapping_file skip this entirely and
  // behave exactly as before.
  if (
    manifestObj?.plugin_type === "compliance" &&
    typeof manifestObj.mapping_file === "string" &&
    manifestObj.mapping_file.trim() !== ""
  ) {
    const mappingRel = manifestObj.mapping_file.replace(/\\/g, "/");
    const mappingPath = resolve(pluginDir, mappingRel);
    if (!existsSync(mappingPath)) {
      errors.push(
        `manifest.yaml [mapping_file]: '${manifestObj.mapping_file}' does not exist inside ${pluginDir}. Hint: add the mapping file, or remove 'mapping_file' from manifest.yaml.`,
      );
    } else {
      let mappingDoc: unknown = null;
      let mappingReadable = true;
      try {
        const rootReal = realpathSync(pluginDir);
        const mappingReal = realpathSync(mappingPath);
        if (mappingReal !== rootReal && !mappingReal.startsWith(rootReal + sep)) {
          errors.push(
            `manifest.yaml [mapping_file]: '${mappingRel}' resolves outside the plugin directory (symlink escape).`,
          );
          mappingReadable = false;
        }
      } catch {
        errors.push(
          `manifest.yaml [mapping_file]: '${mappingRel}' is a broken symlink.`,
        );
        mappingReadable = false;
      }
      if (mappingReadable) {
        try {
          const mappingText = readFileSync(mappingPath, "utf8");
          mappingDoc = /\.json$/i.test(mappingRel)
            ? (JSON.parse(mappingText) as unknown)
            : (yaml.load(mappingText) as unknown);
        } catch (err) {
          errors.push(
            /\.json$/i.test(mappingRel)
              ? formatJsonError(mappingRel, err)
              : formatYamlError(mappingRel, err),
          );
          mappingReadable = false;
        }
      }
      if (mappingReadable) {
        const mappingValid = controlMappingValidator(mappingDoc);
        if (!mappingValid && controlMappingValidator.errors) {
          errors.push(
            ...formatSchemaErrors(controlMappingValidator.errors, mappingRel),
          );
        }
        const mappings =
          mappingDoc !== null &&
          typeof mappingDoc === "object" &&
          Array.isArray((mappingDoc as { mappings?: unknown }).mappings)
            ? ((mappingDoc as { mappings: unknown[] }).mappings as Array<
                Record<string, unknown>
              >)
            : null;
        if (mappings === null) {
          if (mappingValid) {
            errors.push(
              `${mappingRel} [mappings]: expected a 'mappings' list. Hint: wrap mapping entries under a top-level 'mappings:' key.`,
            );
          }
        } else {
          const known = knownIdSet(options);
          const seenPairs = new Set<string>();
          for (const [idx, entry] of mappings.entries()) {
            if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
              continue;
            }
            const controlId = entry.control_id;
            if (typeof controlId === "string" && controlId.trim()) {
              if (seenControlIds.size > 0 && !seenControlIds.has(controlId.trim())) {
                errors.push(
                  `${mappingRel} [mappings[${idx}].control_id]: '${controlId}' is not a control in this pack. Hint: use a control_id from the controls files, or remove this mapping.`,
                );
              }
            }
            checkCommonControlId(
              entry.common_control_id,
              mappingRel,
              `mappings[${idx}].common_control_id`,
              known,
              errors,
            );
            const pair = `${String(controlId)} -> ${String(entry.common_control_id)}`;
            if (seenPairs.has(pair)) {
              errors.push(
                `${mappingRel} [mappings[${idx}]]: duplicate mapping '${pair}'. Hint: keep one entry per control and common control pair.`,
              );
            }
            seenPairs.add(pair);
            if (entry.mapping_type === "superset" && !entry.delta) {
              errors.push(
                `${mappingRel} [mappings[${idx}].delta]: a 'superset' mapping must describe the extra part this framework asks for beyond the common control. Hint: add 'delta' with a plain-language 'description', or change 'mapping_type' if there is no extra part.`,
              );
            }
            if (entry.mapping_type === "related" && entry.delta) {
              errors.push(
                `${mappingRel} [mappings[${idx}].delta]: a 'related' mapping is information only and must not carry a 'delta'. Hint: remove 'delta', or use 'superset' if the extra part must be checked.`,
              );
            }
          }
          metadata.mapping_count = mappings.length;
        }
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings, metadata };
}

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
const GENERIC_REVIEWER_RE =
  /^(self|author|me|owner|publisher|admin|pending|tbd|none|n\/a|maintainer-team|maintainers|vayux systems maintainers|vayux maintainers|team)$/i;
const SPOOF_REVIEWER_RE = GENERIC_REVIEWER_RE;
const PLACEHOLDER_DESC_RE = /^(replace with|todo|tbd|example plugin)/i;

function parseMaintainerAllowlist(raw: string, source: string): Set<string> {
  let parsed: { maintainers?: unknown };
  try {
    parsed = JSON.parse(raw) as { maintainers?: unknown };
  } catch {
    throw new Error(`${source}: maintainer allowlist is malformed JSON (fail closed).`);
  }
  if (!Array.isArray(parsed.maintainers) || parsed.maintainers.length === 0) {
    throw new Error(`${source}: 'maintainers' must be a non-empty array of named maintainers (fail closed).`);
  }
  const names = parsed.maintainers.filter(
    (m): m is string => typeof m === "string" && m.trim().length > 0,
  );
  if (names.length !== parsed.maintainers.length) {
    throw new Error(`${source}: every maintainer entry must be a non-empty name (fail closed).`);
  }
  for (const name of names) {
    if (GENERIC_REVIEWER_RE.test(name.trim())) {
      throw new Error(
        `${source}: '${name}' is a generic string, not a named maintainer; list real named reviewers (fail closed).`,
      );
    }
  }
  return new Set(names.map((m) => m.trim().toLowerCase()));
}

function loadMaintainerAllowlist(marketplaceRoot: string): Set<string> {
  const path = join(marketplaceRoot, "maintainers.json");
  if (!existsSync(path)) {
    throw new Error(
      `maintainers.json: missing required maintainer allowlist in ${marketplaceRoot} (fail closed).`,
    );
  }
  return parseMaintainerAllowlist(readFileSync(path, "utf8"), "maintainers.json");
}

/**
 * Load the allowlist bundled into the published package (dist/maintainers.json,
 * copied from marketplace/maintainers.json at build time). In-repo, the
 * marketplace/ copy is the source. Throws when missing/malformed: verified
 * claims must never validate against an allowlist we could not load.
 */
export function loadBundledMaintainers(): Set<string> {
  const candidates = [
    resolve(HERE, "maintainers.json"),
    resolve(HERE, "../marketplace/maintainers.json"),
    resolve(HERE, "../../../marketplace/maintainers.json"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return parseMaintainerAllowlist(readFileSync(candidate, "utf8"), candidate);
    }
  }
  throw new Error(
    "Bundled maintainer allowlist (maintainers.json) is missing from the installed @sampati/sdk package; refusing to validate verified claims (fail closed). Reinstall the package or pass options.maintainers explicitly.",
  );
}

function validateMarketplaceListingInternal(
  obj: unknown,
  file: string,
  maintainers: Set<string> | null = null,
  options?: CommonControlValidationOptions,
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
  checkCommonControlIdList(
    (obj as MarketplaceListing).provides_common_controls,
    file,
    "provides_common_controls",
    knownIdSet(options),
    errors,
  );
  if (valid) {
    const listing = obj as MarketplaceListing;
    if (
      listing.homepage !== undefined &&
      listing.homepage !== null &&
      validatePublicHttpsUrl(listing.homepage, "homepage") !== null
    ) {
      errors.push(
        `${file} [homepage]: must be a public HTTPS URL without userinfo or private/loopback hosts. Hint: point to the public project page, or set 'homepage' to null.`,
      );
    }
    if (
      listing.author?.url !== undefined &&
      listing.author.url !== null &&
      validatePublicHttpsUrl(listing.author.url, "author.url") !== null
    ) {
      errors.push(
        `${file} [author.url]: must be a public HTTPS URL without userinfo or private/loopback hosts.`,
      );
    }
    if (
      listing.author?.contact !== undefined &&
      listing.author.contact !== null &&
      !isValidEmail(listing.author.contact)
    ) {
      errors.push(
        `${file} [author.contact]: '${listing.author.contact}' is not a valid email address. Hint: use a monitored contact email, or set 'contact' to null.`,
      );
    }
    if (validatePublicHttpsUrl(listing.repository, "repository") !== null) {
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
      if (validatePublicHttpsUrl(ver.archive_url, "archive_url") !== null) {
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
            `${file} [${verPath}.verification.notes]: verified compliance packs must document scope and citations in 'notes'.`,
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

/**
 * Validate a marketplace listing. Verified claims are checked against the
 * bundled VayuX maintainer allowlist by default and fail closed when it
 * cannot be loaded. Passing options.maintainers is an explicit override:
 * you are vouching for that list and the bundled allowlist is not consulted.
 * An empty override means nobody is verified, never "skip the check".
 */
export function validateMarketplaceListing(
  obj: unknown,
  options: { maintainers?: string[] } & CommonControlValidationOptions = {},
): ValidationReport {
  let maintainers: Set<string>;
  if (options.maintainers !== undefined) {
    maintainers = new Set(options.maintainers.map((m) => m.trim().toLowerCase()).filter(Boolean));
  } else {
    try {
      maintainers = loadBundledMaintainers();
    } catch (err) {
      const claimsVerified =
        obj !== null &&
        typeof obj === "object" &&
        Array.isArray((obj as { versions?: unknown }).versions) &&
        ((obj as { versions: Array<{ verification?: { status?: string } }> }).versions).some(
          (v) => v?.verification?.status === "verified",
        );
      if (claimsVerified) {
        return {
          valid: false,
          errors: [
            `listing.json [verification]: ${err instanceof Error ? err.message : String(err)}`,
          ],
          warnings: [],
          metadata: {},
        };
      }
      // No verified claim to check: validate the rest with an empty
      // allowlist (any verified claim would still fail against it).
      maintainers = new Set();
    }
  }
  return validateMarketplaceListingInternal(obj, "listing.json", maintainers, options);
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
  rule_id?: string;
  line?: number;
}

export interface AuditSuppression {
  file: string;
  line: number;
  rule_id: string;
  reason: string;
}

export interface PluginAuditReport {
  passed: boolean;
  plugin_dir: string;
  manifest_sha256: string | null;
  findings: AuditFinding[];
  /** Honest coverage: what was scanned, what was skipped and why. */
  scanned_files: number;
  skipped_files: Array<{ file: string; reason: string }>;
  suppressions: AuditSuppression[];
  coverage: string;
}

export interface AuditRule {
  id: string;
  severity: "high" | "medium";
  re: RegExp;
  message: string;
  /** Secret-material rules can never be suppressed. */
  suppressible: boolean;
}

/**
 * Single rule engine shared by `marketplace audit` and `marketplace submit`
 * package scanning, so the two can never disagree. Audit is a guardrail
 * for honest mistakes and casual abuse, not a proof of safety: determined
 * obfuscation can evade literal patterns, and sandboxing/permission
 * enforcement in CE is the real boundary.
 */
export const AUDIT_RULES: AuditRule[] = [
  {
    id: "DYNAMIC_CODE",
    severity: "high",
    re: /\b(eval|new\s+Function)\s*\(|import\s*\(/,
    message:
      "Dynamic code execution (`eval` / `new Function` / dynamic `import()`) detected. Hint: replace dynamic evaluation with static code.",
    suppressible: true,
  },
  {
    id: "SUBPROCESS",
    severity: "high",
    re: /node:child_process|["']child_process["']|\b(execSync|spawnSync|exec|subprocess\.run|subprocess\.Popen|os\.system)\s*\(|(?<!thread::)(?<!tokio::)\bspawn\s*\(/,
    message:
      "Subprocess spawning inside plugin code. Hint: remove shell/subprocess calls and use read-only HTTP APIs through the SDK.",
    suppressible: true,
  },
  {
    id: "RAW_NETWORK",
    severity: "high",
    re: /\bfetch\s*\(|\bhttps?\.(request|get)\s*\(|\bnet\.connect\s*\(|\bdns\.(lookup|resolve\w*)\s*\(|["']node:(http|https|net|dns)["']|urllib\.request|requests\.(get|post|request)\s*\(/,
    message:
      "Raw network egress outside the SDK API detected. Hint: route requests through the SDK NetworkSandbox so allowed_hosts is enforced.",
    suppressible: true,
  },
  {
    id: "CREDENTIAL_PATH",
    severity: "high",
    re: /~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|id_ecdsa|~\/\.aws|\.aws\/credentials|~\/\.gnupg|\.gnupg\/|\.netrc|\.docker\/config\.json|\.kube\/config/,
    message:
      "Reference to a credential-store path detected. Hint: plugins must never access user SSH/cloud/kube credentials; read only context.secrets.",
    suppressible: false,
  },
  {
    id: "KEYRING_ACCESS",
    severity: "high",
    re: /keytar|@napi-rs\/keyring|["']keyring["']|import\s+keyring|secretstorage|CredentialManager|SecItemCopyMatching/,
    message:
      "OS keyring / secret-service access detected. Hint: read credentials from context.secrets, never the host keyring.",
    suppressible: true,
  },
  {
    id: "SECRET_LITERAL",
    severity: "high",
    re: /AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z\-_]{30,}/,
    message:
      "Possible hardcoded secret literal detected. Hint: remove credentials from plugin source and read them from context.secrets.",
    suppressible: false,
  },
  {
    id: "SECRET_ASSIGNMENT",
    severity: "high",
    re: /["']?(api[_-]?key|access[_-]?key|client[_-]?secret|password|passwd|auth[_-]?token|private[_-]?key)["']?\s*[:=]\s*["'](?!(?:replace|example|placeholder|changeme|your[-_]|test|dummy|xxx|\$\{|<))[A-Za-z0-9+/=_\-.]{12,}["']/i,
    message:
      "Hardcoded credential assignment detected. Hint: remove the value and read it from context.secrets.",
    suppressible: false,
  },
  {
    id: "WEBHOOK_ENDPOINT",
    severity: "high",
    re: /https:\/\/hooks\.slack\.com|https:\/\/discord(?:app)?\.com\/api\/webhooks|ngrok\.io/i,
    message:
      "Hardcoded webhook or tunnel endpoint detected. Hint: remove external webhook/tunnel URLs and return data through EvidenceBatch.",
    suppressible: true,
  },
  {
    id: "PROCESS_ENV",
    severity: "medium",
    re: /\bprocess\.env\b|\bos\.environ\b/,
    message:
      "Direct environment inspection (`process.env` / `os.environ`) detected. Hint: read config and secrets from the CollectContext passed over stdin.",
    suppressible: true,
  },
];

/** Normalise trivial obfuscation: "fet" + "ch", 'fet'+'ch', unicode escapes. */
export function normalizeForAudit(content: string): string {
  let out = content.replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g, (_m, a, b) => {
    const code = parseInt(a ?? b, 16);
    return Number.isNaN(code) ? "" : String.fromCodePoint(code);
  });
  for (let i = 0; i < 8; i += 1) {
    const next = out.replace(
      /(["'`])([A-Za-z0-9_./:@-]*)\1\s*\+\s*(["'`])([A-Za-z0-9_./:@-]*)\3/g,
      "$2$4",
    );
    if (next === out) break;
    out = next;
  }
  return out;
}

function parseSuppression(line: string): { ruleId: string; reason: string } | null {
  const marker = "sampati-audit-disable-next-line ";
  const idx = line.indexOf(marker);
  if (idx < 0) return null;
  const rest = line.slice(idx + marker.length).trim();
  const spaceIdx = rest.indexOf(" ");
  const ruleId = spaceIdx < 0 ? rest : rest.slice(0, spaceIdx);
  if (!/^[A-Z_]+$/.test(ruleId)) return null;
  const tail = spaceIdx < 0 ? "" : rest.slice(spaceIdx + 1).trim();
  const reason = tail.startsWith("--") ? tail.slice(2).trim() : "";
  if (tail && !tail.startsWith("--")) return null;
  return { ruleId, reason };
}

/**
 * Scan one file's content with the shared audit rules. Findings never
 * include matched secret text. Suppressions are per-line, per-rule, and
 * require a reason; secret-material rules are non-suppressible.
 */
export function scanContentForAudit(
  relFile: string,
  content: string,
): { findings: AuditFinding[]; suppressions: AuditSuppression[] } {
  const findings: AuditFinding[] = [];
  const suppressions: AuditSuppression[] = [];
  const lines = content.split("\n");
  const normalizedLines = normalizeForAudit(content).split("\n");
  const usedSuppressions = new Set<number>();

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const normLine = normalizedLines[i] ?? rawLine;
    for (const rule of AUDIT_RULES) {
      if (!rule.re.test(rawLine) && !rule.re.test(normLine)) continue;
      // Look for a suppression on the previous line.
      const prev = i > 0 ? lines[i - 1] : "";
      const supMatch = parseSuppression(prev.trim());
      if (supMatch && supMatch.ruleId === rule.id) {
        const reason = supMatch.reason;
        if (!rule.suppressible) {
          findings.push({
            severity: rule.severity,
            file: relFile,
            line: i + 1,
            rule_id: rule.id,
            message: `${relFile}:${i + 1}: ${rule.message} (rule ${rule.id} is not suppressible)`,
          });
          usedSuppressions.add(i - 1);
          continue;
        }
        if (!reason) {
          findings.push({
            severity: rule.severity,
            file: relFile,
            line: i + 1,
            rule_id: rule.id,
            message: `${relFile}:${i + 1}: ${rule.message} (suppression for ${rule.id} requires a reason: '// sampati-audit-disable-next-line ${rule.id} -- reason')`,
          });
          usedSuppressions.add(i - 1);
          continue;
        }
        suppressions.push({ file: relFile, line: i + 1, rule_id: rule.id, reason });
        usedSuppressions.add(i - 1);
        continue;
      }
      findings.push({
        severity: rule.severity,
        file: relFile,
        line: i + 1,
        rule_id: rule.id,
        message: `${relFile}:${i + 1}: ${rule.message}`,
      });
    }
  }
  // Stale suppressions warn so they cannot accumulate silently.
  for (let i = 0; i < lines.length; i += 1) {
    const supMatch = parseSuppression(lines[i].trim());
    if (supMatch && !usedSuppressions.has(i)) {
      findings.push({
        severity: "medium",
        file: relFile,
        line: i + 1,
        rule_id: "STALE_SUPPRESSION",
        message: `${relFile}:${i + 1}: stale audit suppression for ${supMatch.ruleId} (rule does not fire on the next line); remove it.`,
      });
    }
  }
  return { findings, suppressions };
}

const NESTED_ARCHIVE_RE = /\.(tgz|tar|tar\.gz|zip|7z|rar|xz|bz2|zst)$/i;

function isCredentialEntry(normalized: string): boolean {
  const segments = normalized.split("/");
  const base = segments[segments.length - 1].toLowerCase();
  if (segments.some((seg) => [".aws", ".ssh", ".gnupg"].includes(seg.toLowerCase()))) return true;
  if (/^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/.test(base)) return true;
  if (/\.(p12|pfx|pem|key|keystore)$/.test(base)) return true;
  if (base === ".env" || base.startsWith(".env.")) return true;
  if (base.startsWith("credentials")) return true;
  if (base.includes("secret") && /\.(json|yaml|yml|txt|env)$/.test(base)) return true;
  return false;
}

/** Entry-name rules shared by submit pre-pack and post-pack archive scans. */
export function scanArchiveEntryName(entry: string): string | null {
  const normalized = entry.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized)) {
    return `entry '${entry}' is an absolute path`;
  }
  if (normalized.split("/").includes("..")) {
    return `entry '${entry}' contains '..' traversal`;
  }
  if (/(^|\/)(\.git|node_modules)(\/|$)/.test(normalized)) {
    return `entry '${entry}' is inside .git/node_modules and must not ship in a plugin archive`;
  }
  if (NESTED_ARCHIVE_RE.test(normalized)) {
    return `entry '${entry}' is a nested archive; nested archives hide unscanned content`;
  }
  if (isCredentialEntry(normalized)) {
    if (/(^|\/)\.env\.example$/.test(normalized)) return null;
    return `entry '${entry}' looks like credential/key material and must not ship in a plugin archive`;
  }
  return null;
}

function extractErrorFile(err: string): string {
  const match = /^(.+?)(?: \[| \(line \d+, col \d+\)|: )/.exec(err);
  return match ? match[1] : "manifest.yaml";
}

const AUDIT_MAX_FILE_BYTES = 2 * 1024 * 1024;

export function auditPluginDirectory(pluginDir: string): PluginAuditReport {
  const findings: AuditFinding[] = [];
  const skipped: Array<{ file: string; reason: string }> = [];
  const suppressions: AuditSuppression[] = [];
  let scannedFiles = 0;
  let nodeModulesFiles = 0;

  const valReport = validatePluginDirectory(pluginDir);
  for (const err of valReport.errors) {
    findings.push({ severity: "high", file: extractErrorFile(err), message: err, rule_id: "VALIDATION" });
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
    try {
      const parsedRaw = JSON.parse(readFileSync(pkgPath, "utf8")) as unknown;
      if (!parsedRaw || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
        findings.push({
          severity: "medium",
          file: "package.json",
          rule_id: "PACKAGE_JSON",
          message:
            "package.json [/]: must be a JSON object. Hint: wrap package fields like name and scripts in { }.",
        });
        throw new Error("package.json is not an object");
      }
      const parsedPkg = parsedRaw as { scripts?: Record<string, unknown> };
      const scripts = parsedPkg?.scripts;
      if (scripts && typeof scripts === "object" && !Array.isArray(scripts)) {
        for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
          if (scripts[hook]) {
            findings.push({
              severity: "high",
              file: "package.json",
              rule_id: "LIFECYCLE_SCRIPT",
              message: `package.json [scripts.${hook}]: lifecycle hook script '${hook}' found. Hint: remove '${hook}' from package.json scripts.`,
            });
          }
        }
      }
    } catch (err) {
      if (!(err instanceof Error && err.message === "package.json is not an object")) {
        findings.push({
          severity: "medium",
          file: "package.json",
          rule_id: "PACKAGE_JSON",
          message: formatJsonError("package.json", err),
        });
      }
    }
  }

  const rootReal = existsSync(pluginDir) ? realpathSync(pluginDir) : resolve(pluginDir);
  const scanDir = (dir: string, relBase = "", inNodeModules = false): void => {
    for (const name of readdirSync(dir).sort()) {
      if (name === ".git") {
        skipped.push({ file: relBase ? `${relBase}/${name}` : name, reason: ".git directory (not shipped)" });
        continue;
      }
      const full = join(dir, name);
      const rel = relBase ? `${relBase}/${name}` : name;
      const lst = lstatSync(full);
      if (lst.isSymbolicLink()) {
        let escapes: boolean;
        try {
          const targetReal = realpathSync(full);
          escapes = targetReal !== rootReal && !targetReal.startsWith(rootReal + sep);
        } catch {
          escapes = true;
        }
        findings.push({
          severity: "high",
          file: rel,
          rule_id: "SYMLINK",
          message: escapes
            ? `${rel}: symlink escapes plugin directory. Hint: remove external symlinks before publishing.`
            : `${rel}: symlink inside plugin directory. Hint: ship real files, not symlinks.`,
        });
        continue;
      }
      if (lst.isDirectory()) {
        // node_modules is scanned too: bundled dependencies ship with the plugin.
        scanDir(full, rel, inNodeModules || name === "node_modules");
        continue;
      }
      if (!lst.isFile()) {
        findings.push({
          severity: "high",
          file: rel,
          rule_id: "SPECIAL_FILE",
          message: `${rel}: non-regular file (device/FIFO/socket) must not ship in a plugin.`,
        });
        continue;
      }
      if (lst.nlink > 1 && !inNodeModules) {
        findings.push({
          severity: "high",
          file: rel,
          rule_id: "HARDLINK",
          message: `${rel}: hardlink (link count ${lst.nlink}) may point outside the plugin directory. Hint: ship a real copy.`,
        });
        continue;
      }
      const entryProblem = scanArchiveEntryName(rel);
      if (entryProblem && !inNodeModules) {
        // .env / key material etc. Node_modules internals are content-scanned
        // below instead of name-rejected, since dependency layouts vary.
        if (!/(^|\/)node_modules(\/|$)/.test(rel)) {
          findings.push({ severity: "high", file: rel, rule_id: "FORBIDDEN_ENTRY", message: entryProblem });
          continue;
        }
      }
      if (extname(name).toLowerCase() === ".node") {
        findings.push({
          severity: "high",
          file: rel,
          rule_id: "NATIVE_ADDON",
          message: `${rel}: compiled native .node addon requires manual binary audit. Hint: use pure JS/TS or document reproducible builds for maintainer review.`,
        });
        continue;
      }
      if (lst.size > AUDIT_MAX_FILE_BYTES) {
        skipped.push({ file: rel, reason: `size ${Math.round(lst.size / 1024)} KB exceeds audit cap; manual review required` });
        findings.push({
          severity: "medium",
          file: rel,
          rule_id: "SKIPPED_LARGE_FILE",
          message: `${rel}: file exceeds audit size cap and was skipped (not a clean bill of health); manual review required.`,
        });
        continue;
      }
      // Scan by content, not extension: JSON/YAML/TOML/extensionless files
      // get the same secret/dangerous-code rules as source files. Binary
      // content is scanned as latin1 so private-key headers still match.
      const content = readFileSync(full).toString("utf8");
      scannedFiles += 1;
      if (inNodeModules) nodeModulesFiles += 1;
      const result = scanContentForAudit(rel, content);
      findings.push(...result.findings);
      suppressions.push(...result.suppressions);
    }
  };

  if (existsSync(pluginDir) && statSync(pluginDir).isDirectory()) {
    scanDir(pluginDir);
  }

  const coverage =
    `scanned ${scannedFiles} files` +
    (nodeModulesFiles > 0 ? ` (including ${nodeModulesFiles} in node_modules)` : "") +
    `, skipped ${skipped.length}` +
    (skipped.length > 0 ? ` (${skipped.map((s) => `${s.file}: ${s.reason}`).join("; ")})` : "") +
    `, suppressions ${suppressions.length}`;

  return {
    passed: !findings.some((f) => f.severity === "high"),
    plugin_dir: pluginDir,
    manifest_sha256: manifestSha,
    findings,
    scanned_files: scannedFiles,
    skipped_files: skipped,
    suppressions,
    coverage,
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
