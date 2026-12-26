import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import yaml from "js-yaml";
import type { ControlDefinition, EvidenceRecord, PluginManifest } from "./types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCHEMAS_DIR = resolve(HERE, "../../../schemas");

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

export type { EvidenceRecord };
