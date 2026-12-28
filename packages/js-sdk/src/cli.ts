#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import yaml from "js-yaml";
import type { PluginManifest } from "./types.js";
import { checkPluginCompatibility } from "./compat.js";
import {
  auditPluginDirectory,
  buildMarketplaceIndex,
  validateMarketplaceDirectory,
  validatePluginDirectory,
} from "./validator.js";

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
          op: "eq"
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

function initMarketplaceListing(pluginId: string, kind: string, outRoot: string): void {
  if (!/^[a-z0-9][a-z0-9._-]{1,127}$/.test(pluginId)) {
    throw new Error("plugin_id must match ^[a-z0-9][a-z0-9._-]{1,127}$");
  }
  if (kind !== "platform" && kind !== "compliance") {
    throw new Error(
      "Usage: sampati-sdk marketplace init <plugin-id> <platform|compliance> [--out marketplace]",
    );
  }
  const targetDir = resolve(outRoot, "plugins", pluginId);
  if (existsSync(targetDir)) {
    throw new Error(`Marketplace listing already exists: ${targetDir}`);
  }
  mkdirSync(targetDir, { recursive: true });
  const listing = {
    schema_version: "1.0.0",
    plugin_id: pluginId,
    name: pluginId,
    description: "Replace with concise description of what this plugin verifies or collects.",
    plugin_type: kind,
    license: "MIT",
    repository: "https://github.com/ORG/REPO",
    homepage: null,
    author: {
      name: "Author or Organization Name",
      url: "https://github.com/ORG",
      contact: "security@your-domain.invalid",
    },
    latest_verified_version: null,
    permissions: [
      {
        scope: "read_only",
        reason: "Replace with least-privilege read-only access scope.",
        read_only: true,
      },
    ],
    ...(kind === "platform"
      ? { provides_evidence_types: ["vendor.resource_config"] }
      : { framework: "FRAMEWORK-ID", framework_version: "1.0.0", requires_evidence_types: [] }),
    versions: [
      {
        version: "0.1.0",
        commit_sha: "0000000000000000000000000000000000000000",
        archive_url: "https://github.com/ORG/REPO/releases/download/v0.1.0/plugin.tar.gz",
        artifact_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        manifest_sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        sdk_version: ">=0.1.0,<0.2.0",
        runtime: kind === "platform" ? "node" : "yaml",
        release_notes: "Initial verified release.",
        published_at: new Date().toISOString(),
        verification: {
          status: "pending",
          reviewed_by: null,
          reviewed_at: null,
          notes: "Submitted for maintainer commit + archive SHA-256 verification.",
        },
      },
    ],
  };
  writeFileSync(join(targetDir, "listing.json"), JSON.stringify(listing, null, 2) + "\n", "utf8");
  console.log(`Scaffolded Marketplace listing at ${join(targetDir, "listing.json")}`);
}

function argValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] && !args[idx + 1].startsWith("--") ? args[idx + 1] : undefined;
}

function submitMarketplacePlugin(args: string[]): void {
  const pluginDirRaw = args.find((a) => !a.startsWith("--"));
  if (!pluginDirRaw) {
    console.error(
      "Usage: sampati-sdk marketplace submit <plugin-dir> --repo <https://...> [--archive-url <https://...>] [--commit <40-hex>] [--archive <path.tgz>] [--out marketplace]",
    );
    process.exit(1);
  }
  const pluginDir = resolve(pluginDirRaw);
  const outRoot = resolve(argValue(args, "--out") ?? "marketplace");
  const audit = auditPluginDirectory(pluginDir);
  if (!audit.passed || !audit.manifest_sha256) {
    for (const f of audit.findings) {
      console.error(`${f.severity.toUpperCase()} [${f.file}]: ${f.message}`);
    }
    process.exit(1);
  }
  for (const f of audit.findings) {
    console.warn(`${f.severity.toUpperCase()} [${f.file}]: ${f.message}`);
  }

  const manifest = yaml.load(
    readFileSync(join(pluginDir, "manifest.yaml"), "utf8"),
  ) as PluginManifest;

  let repoUrl = argValue(args, "--repo") ?? manifest.homepage ?? "";
  if (!repoUrl) {
    try {
      const origin = execFileSync("git", ["-C", pluginDir, "remote", "get-url", "origin"], {
        encoding: "utf8",
      }).trim();
      repoUrl = origin
        .replace(/^git@github\.com:/, "https://github.com/")
        .replace(/\.git$/, "");
    } catch {
      repoUrl = "https://github.com/YOUR_ORG/YOUR_PLUGIN_REPO";
    }
  }

  let commitSha = argValue(args, "--commit");
  if (!commitSha) {
    try {
      commitSha = execFileSync("git", ["-C", pluginDir, "rev-parse", "HEAD"], {
        encoding: "utf8",
      }).trim();
    } catch {
      commitSha = "0000000000000000000000000000000000000000";
    }
  }

  let archivePath = argValue(args, "--archive");
  let archiveSha256: string;
  if (!archivePath) {
    const outArchive = join(dirname(pluginDir), `${manifest.id}-v${manifest.version}.tgz`);
    execFileSync("tar", [
      "--exclude=node_modules/.cache",
      "--exclude=.git",
      "-C",
      dirname(pluginDir),
      "-czf",
      outArchive,
      basename(pluginDir),
    ]);
    archivePath = outArchive;
  }
  archiveSha256 = createHash("sha256").update(readFileSync(resolve(archivePath))).digest("hex");

  const archiveUrl =
    argValue(args, "--archive-url") ??
    `${repoUrl.replace(/\/$/, "")}/releases/download/v${manifest.version}/${basename(archivePath)}`;

  const targetDir = join(outRoot, "plugins", manifest.id);
  mkdirSync(targetDir, { recursive: true });
  const listingPath = join(targetDir, "listing.json");
  const existing = existsSync(listingPath)
    ? (JSON.parse(readFileSync(listingPath, "utf8")) as {
        latest_verified_version?: string | null;
        versions?: Array<Record<string, unknown>>;
      })
    : null;

  const newEntry = {
    version: manifest.version,
    commit_sha: commitSha,
    archive_url: archiveUrl,
    artifact_sha256: archiveSha256,
    manifest_sha256: audit.manifest_sha256,
    sdk_version: manifest.sdk_version ?? ">=0.1.0,<0.2.0",
    runtime: manifest.runtime ?? null,
    release_notes: `Submitted release v${manifest.version} at commit ${commitSha.slice(0, 7)}.`,
    published_at: new Date().toISOString(),
    verification: {
      status: "pending",
      reviewed_by: null,
      reviewed_at: null,
      notes: "Submitted for maintainer review (listed in Dashboard as unverified until reviewed).",
    },
  };

  const priorVersions = (existing?.versions ?? []).filter(
    (v) => v.version !== manifest.version,
  );
  const listing = {
    schema_version: "1.0.0",
    plugin_id: manifest.id,
    name: manifest.name,
    description: manifest.description,
    plugin_type: manifest.plugin_type,
    license: manifest.license ?? "MIT",
    repository: repoUrl,
    homepage: manifest.homepage ?? null,
    author: {
      name: manifest.author ?? "Community Contributor",
      url: repoUrl,
    },
    latest_verified_version: existing?.latest_verified_version ?? null,
    permissions: manifest.permissions ?? [],
    ...(manifest.plugin_type === "platform"
      ? { provides_evidence_types: manifest.provides_evidence_types ?? [] }
      : {
          framework: manifest.framework ?? null,
          framework_version: manifest.framework_version ?? null,
          requires_evidence_types: manifest.requires_evidence_types ?? [],
        }),
    versions: [newEntry, ...priorVersions],
  };

  writeFileSync(listingPath, JSON.stringify(listing, null, 2) + "\n", "utf8");
  console.log(
    JSON.stringify(
      {
        listing: listingPath,
        archive: archivePath,
        plugin_id: manifest.id,
        version: manifest.version,
        commit_sha: commitSha,
        artifact_sha256: archiveSha256,
        manifest_sha256: audit.manifest_sha256,
      },
      null,
      2,
    ),
  );
}

function handleMarketplaceCommand(args: string[]): void {
  const sub = args[0];
  const outIdx = args.indexOf("--out");
  const outDir = outIdx >= 0 && args[outIdx + 1] ? args[outIdx + 1] : "marketplace";

  if (sub === "init") {
    const pluginId = args[1] ?? "";
    const kind = args[2] ?? "";
    initMarketplaceListing(pluginId, kind, outDir);
    return;
  }
  if (sub === "submit") {
    submitMarketplacePlugin(args.slice(1));
    return;
  }
  if (sub === "audit") {
    const target = args[1];
    if (!target) {
      console.error("Usage: sampati-sdk marketplace audit <plugin-dir>");
      process.exit(1);
    }
    const report = auditPluginDirectory(resolve(target));
    console.log(JSON.stringify(report, null, 2));
    if (!report.passed) process.exit(1);
    return;
  }
  if (sub === "validate") {
    const target = args[1] && !args[1].startsWith("--") ? args[1] : "marketplace";
    const strict = args.includes("--strict");
    const report = validateMarketplaceDirectory(resolve(target), { strictRegistryParity: strict });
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
  if (sub === "build") {
    const target = args[1] && !args[1].startsWith("--") ? args[1] : "marketplace";
    const root = resolve(target);
    const registry = buildMarketplaceIndex(root);
    writeFileSync(join(root, "registry.json"), JSON.stringify(registry, null, 2) + "\n", "utf8");
    console.log(
      JSON.stringify(
        { built: join(root, "registry.json"), total_plugins: registry.plugins.length },
        null,
        2,
      ),
    );
    return;
  }
  console.error("Usage: sampati-sdk marketplace <init|submit|audit|validate|build> ...");
  process.exit(1);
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
  if (cmd === "check") {
    const dir = args[1];
    if (!dir || dir.startsWith("--")) {
      console.error("Usage: sampati-sdk check <plugin-dir> [--sdk-version <ver>] [--ce-version <ver>]");
      process.exit(1);
    }
    const rest = args.slice(2);
    let sdkVersion: string | undefined;
    let ceVersion: string | undefined;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      let flag = token;
      let val: string | undefined;
      const eq = token.indexOf("=");
      if (eq >= 0) {
        flag = token.slice(0, eq);
        val = token.slice(eq + 1);
      } else {
        val = rest[i + 1];
        i += 1;
      }
      if (flag !== "--sdk-version" && flag !== "--ce-version") {
        console.error(`Unknown argument: ${token}`);
        process.exit(1);
      }
      if (!val || val.startsWith("--")) {
        console.error(`Missing value for ${flag}`);
        process.exit(1);
      }
      if (flag === "--sdk-version") {
        if (sdkVersion !== undefined) {
          console.error("Duplicate flag: --sdk-version");
          process.exit(1);
        }
        sdkVersion = val;
      } else {
        if (ceVersion !== undefined) {
          console.error("Duplicate flag: --ce-version");
          process.exit(1);
        }
        ceVersion = val;
      }
    }
    const report = checkPluginCompatibility(resolve(dir), {
      sdkVersion,
      ceVersion,
      explicitSdkVersion: sdkVersion !== undefined,
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.compatible) {
      process.exit(1);
    }
    return;
  }
  if (cmd === "marketplace") {
    handleMarketplaceCommand(args.slice(1));
    return;
  }
  console.error("Usage: sampati-sdk <init|validate|check|marketplace> ...");
  process.exit(1);
}

main();
