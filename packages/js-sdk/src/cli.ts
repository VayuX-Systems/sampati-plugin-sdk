#!/usr/bin/env node
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { validatePluginDirectory } from "./validator.js";

function slugify(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!slug) {
    throw new Error("Plugin name must contain alphanumeric characters");
  }
  return slug;
}

function initPlugin(kind: string, name: string, outRoot: string): void {
  if (kind !== "platform" && kind !== "compliance") {
    throw new Error("Usage: sampati-sdk init <platform|compliance> <name> [--out dir]");
  }
  const slug = slugify(name);
  const kebab = slug.replace(/_/g, "-");
  const pkgName = `sampati-plugin-${kebab}`;
  const target = resolve(outRoot, pkgName);
  if (existsSync(target)) {
    throw new Error(`Target directory already exists: ${target}`);
  }

  mkdirSync(join(target, "src"), { recursive: true });
  writeFileSync(
    join(target, "package.json"),
    JSON.stringify(
      {
        name: pkgName,
        version: "0.1.0",
        type: "module",
        license: "MIT",
        scripts: {
          build: "tsc -p tsconfig.json",
        },
        dependencies: {
          "@sampati/sdk": "^0.1.0",
          "js-yaml": "^4.1.0",
        },
        devDependencies: {
          "@types/js-yaml": "^4.0.9",
          "@types/node": "^22.10.5",
          typescript: "^5.7.2",
        },
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );
  writeFileSync(
    join(target, "tsconfig.json"),
    JSON.stringify(
      {
        compilerOptions: {
          target: "ES2023",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          outDir: "./dist",
          rootDir: "./src",
          strict: true,
          esModuleInterop: true,
          skipLibCheck: true,
        },
        include: ["src/**/*.ts"],
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );

  if (kind === "platform") {
    const pluginId = `custom.${slug}`;
    writeFileSync(
      join(target, "manifest.yaml"),
      `schema_version: "1.0.0"
id: "${pluginId}"
name: "${name}"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "dist/plugin.js"
command: ["node", "dist/plugin.js"]
description: "Platform evidence collector for ${name}."
license: "MIT"
permissions:
  - scope: "read_only"
    reason: "Collect configuration metadata for compliance checks."
    read_only: true
provides_evidence_types:
  - "${slug}.settings"
config_schema:
  - name: "endpoint_url"
    label: "Endpoint URL"
    type: "url"
    required: true
  - name: "api_token"
    label: "Read-only API Token"
    type: "secret"
    required: true
    secret: true
`,
      "utf8",
    );
    writeFileSync(
      join(target, "src", "plugin.ts"),
      `import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import {
  buildEvidenceRecord,
  servePlatformPlugin,
  type CollectContext,
  type PlatformPlugin,
  type PluginManifest,
} from "@sampati/sdk";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export const plugin: PlatformPlugin = {
  manifest(): PluginManifest {
    return yaml.load(readFileSync(join(ROOT, "manifest.yaml"), "utf8")) as PluginManifest;
  },
  async healthCheck(ctx: CollectContext) {
    return { ok: Boolean(ctx.secrets.api_token), message: "Plugin scaffold ready" };
  },
  async collect(ctx: CollectContext) {
    const clean = ctx.sanitize({ configured: true });
    return {
      status: "complete",
      records: [
        buildEvidenceRecord({
          evidence_type: "${slug}.settings",
          resource_id: "default",
          resource_name: "${name} default",
          source_plugin_id: "${pluginId}",
          collection_status: "complete",
          raw: clean,
          normalized: clean,
        }),
      ],
    };
  },
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(plugin);
}
`,
      "utf8",
    );
  } else {
    const pluginId = `framework.${slug}`;
    const frameworkId = slug.toUpperCase();
    mkdirSync(join(target, "controls"), { recursive: true });
    writeFileSync(
      join(target, "manifest.yaml"),
      `schema_version: "1.0.0"
id: "${pluginId}"
name: "${name}"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls/controls.yaml"
description: "Compliance framework package for ${name}."
license: "MIT"
framework: "${frameworkId}"
framework_version: "2026.1"
requires_evidence_types:
  - "${slug}.settings"
`,
      "utf8",
    );
    writeFileSync(
      join(target, "controls", "controls.yaml"),
      `controls:
  - schema_version: "1.0.0"
    control_id: "${frameworkId}-001"
    framework: "${frameworkId}"
    framework_version: "2026.1"
    title: "Baseline configuration present"
    description: "Verify the target system reports configured=true."
    category: "baseline"
    severity: "medium"
    requires:
      - "${slug}.settings"
    max_evidence_age_hours: 168
    rule:
      engine: "yaml"
      quantifier: "all"
      all_of:
        - field: "configured"
          op: "equals"
          value: true
    citations:
      - source: "${name}"
        clause: "Section 1"
        excerpt: "Replace with lawyer-reviewed legal citation."
    remediation: "Configure the target system and re-run collection."
`,
      "utf8",
    );
    writeFileSync(
      join(target, "src", "plugin.ts"),
      `import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import {
  loadControlsYaml,
  type CompliancePlugin,
  type PluginManifest,
} from "@sampati/sdk";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export const plugin: CompliancePlugin = {
  manifest(): PluginManifest {
    return yaml.load(readFileSync(join(ROOT, "manifest.yaml"), "utf8")) as PluginManifest;
  },
  controls() {
    return loadControlsYaml(join(ROOT, "controls", "controls.yaml"));
  },
};
`,
      "utf8",
    );
  }
  console.log(`Scaffolded ${kind} plugin at ${target}`);
}

function main(): void {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (cmd === "validate") {
    const dir = args[1];
    if (!dir) {
      console.error("Usage: sampati-sdk validate <plugin-dir>");
      process.exit(1);
    }
    const report = validatePluginDirectory(resolve(dir));
    for (const warn of report.warnings) {
      console.warn(`WARNING: ${warn}`);
    }
    if (!report.valid) {
      for (const err of report.errors) {
        console.error(`ERROR: ${err}`);
      }
      process.exit(1);
    }
    console.log(JSON.stringify({ valid: true, ...report.metadata }, null, 2));
    return;
  }
  if (cmd === "init") {
    const kind = args[1] ?? "";
    const name = args[2] ?? "";
    const outIdx = args.indexOf("--out");
    const outDir = outIdx >= 0 && args[outIdx + 1] ? args[outIdx + 1] : ".";
    initPlugin(kind, name, outDir);
    return;
  }
  console.error("Usage: sampati-sdk <init|validate> ...");
  process.exit(1);
}

main();
