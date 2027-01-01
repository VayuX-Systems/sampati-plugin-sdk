#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import yaml from "js-yaml";
import { checkPluginCompatibility } from "./compat.js";
import {
  CLI_COMMAND_NAMES,
  MARKETPLACE_SUBCOMMAND_NAMES,
  findCommandSpec,
  findMarketplaceSubcommandSpec,
  formatCommandHelp,
  formatTopLevelHelp,
  getFlagValue,
  validateCommandFlags,
} from "./cli-help.js";
import { runDevOnce, watchPluginDev } from "./dev.js";
import { analyzePluginMigration } from "./migrate.js";
import { generateMockEvidence } from "./mock.js";
import { PLAYGROUND_TRUST_WARNING, runPluginPlayground } from "./playground.js";
import { validatePublicHttpsUrl } from "./security.js";
import { generateSigningKeyPair, parseRevocationList, signArtifact, verifyArtifactSignature } from "./signing.js";
import type { CollectionStatus, MarketplaceRegistry, PluginManifest } from "./types.js";
import { SDK_VERSION } from "./types.js";
import { checkPluginUpdates } from "./updates.js";
import {
  auditPluginDirectory,
  buildMarketplaceIndex,
  scanArchiveEntryName,
  scanContentForAudit,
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

function safeLiteral(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t");
}

function loadStringRecordFile(pathRaw: string | undefined, flag: string): Record<string, string> {
  if (!pathRaw) return {};
  const parsed = JSON.parse(readFileSync(resolve(pathRaw), "utf8")) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${flag} must point to a JSON object mapping string keys to string values`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (typeof v !== "string") {
      throw new Error(`${flag} value for key '${k}' must be a string`);
    }
    out[k] = v;
  }
  return out;
}


function scaffoldReadme(kind: string, name: string): string {
  const validateLines =
    kind === "country"
      ? [
          "node --test tests/*.test.mjs",
          "npx sampati-sdk validate .",
          "npx sampati-sdk marketplace audit .",
        ]
      : [
          "npm test",
          "npx sampati-sdk validate .",
          "npx sampati-sdk marketplace audit .",
          "npm install",
          "npm run build",
        ];
  return [
    `# ${name}`,
    "",
    `A Sampati ${kind} plugin scaffolded with the Sampati Plugin SDK. Replace this paragraph with what the plugin collects or checks, which system it talks to, and what evidence or controls it provides.`,
    "",
    "## Develop",
    "",
    "```bash",
    ...validateLines,
    "```",
    "",
    "The starter test in `tests/` passes against the scaffold as generated and checks the manifest declarations. Extend it with a control assertion and an evidence mock for your plugin (`sampati-sdk mock-evidence` generates sample evidence). Run validate and audit before installing dependencies: the audit scans `node_modules` too, and third-party dependency code will drown your own findings.",
    "",
    "## Declare access honestly",
    "",
    "- `permissions` in `manifest.yaml` are read-only scopes with a reason each; write scopes are rejected.",
    "- `allowed_hosts` lists the exact outbound hostnames the plugin contacts. Declare a host before making network calls to it; `*` and private/loopback hosts are never allowed, and only https is permitted.",
    "- Secrets are declared in `config_schema` with `secret: true` and never given default values.",
    "",
    "## Publish",
    "",
    "Validate and audit cleanly first, then follow the marketplace submission guide in the Sampati Plugin SDK repository (`marketplace/PUBLISHING.md`): tag a release, generate the listing with `sampati-sdk marketplace submit`, and open a pull request adding only your listing file.",
    "",
    "Note: the SDK is not published to npm yet. Until the first registry publish, install it from a Sampati Plugin SDK checkout instead of `npm install`: run `npm pack` in `packages/js-sdk/` there, then `npm install <path-to-the-tarball>` here. The scaffold pins the exact SDK version it was generated with.",
    "",
  ].join("\n");
}

function scaffoldTest(kind: string): string {
  const checks =
    kind === "platform"
      ? [
          'assert.match(manifest, /plugin_type: "platform"/);',
          "assert.match(manifest, /allowed_hosts:/);",
          "assert.match(manifest, /read_only: true/);",
          'assert.ok(!manifest.includes("read_only: false"));',
        ]
      : [
          'assert.match(manifest, /plugin_type: "compliance"/);',
          'const controls = readFileSync(join(ROOT, "controls", "controls.yaml"), "utf8");',
          'assert.match(controls, /op: "eq"/);',
          "assert.match(controls, /control_id:/);",
        ];
  return [
    'import assert from "node:assert/strict";',
    'import { existsSync, readFileSync } from "node:fs";',
    'import { dirname, join } from "node:path";',
    'import test from "node:test";',
    'import { fileURLToPath } from "node:url";',
    "",
    'const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");',
    "",
    'test("scaffold manifest declares the plugin honestly", () => {',
    '  const manifest = readFileSync(join(ROOT, "manifest.yaml"), "utf8");',
    ...checks.map((line) => "  " + line),
    '  assert.ok(existsSync(join(ROOT, "README.md")));',
    "});",
    "",
  ].join("\n");
}

function writeScaffoldReadmeAndTest(target: string, kind: string, name: string): void {
  mkdirSync(join(target, "tests"), { recursive: true });
  writeFileSync(join(target, "README.md"), scaffoldReadme(kind, name), "utf8");
  writeFileSync(join(target, "tests", "scaffold.test.mjs"), scaffoldTest(kind), "utf8");
}

function initPlugin(kind: string, name: string, outRoot: string): void {
  const escapedName = safeLiteral(name);
  if (kind === "python") {
    throw new Error(
      "Python is not supported: there is no Python SDK and new plugins must not be built in Python. " +
        "Supported scaffolds: platform (TypeScript), compliance (YAML pack), country (YAML country pack).",
    );
  }
  if (kind === "country") {
    const slug = slugify(name);
    const kebab = slug.replace(/_/g, "-");
    const target = resolve(outRoot, `sampati-country-pack-${kebab}`);
    if (existsSync(target)) throw new Error(`Target directory already exists: ${target}`);
    mkdirSync(join(target, "controls"), { recursive: true });
    mkdirSync(join(target, "locales"), { recursive: true });
    writeFileSync(
      join(target, "manifest.yaml"),
      `schema_version: "1.0.0"
id: "country.${slug}"
name: "${escapedName} Country Pack"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls/controls.yaml"
description: "Country compliance pack template for ${escapedName}."
license: "MIT"
framework: "${slug.toUpperCase()}"
framework_version: "2026.1"
requires_evidence_types:
  - "identity_config"
`,
      "utf8",
    );
    writeFileSync(
      join(target, "controls", "controls.yaml"),
      `controls:
  - schema_version: "1.0.0"
    control_id: "${slug.toUpperCase()}-001"
    framework: "${slug.toUpperCase()}"
    framework_version: "2026.1"
    title: "Multi-factor authentication for privileged accounts"
    description: "Ensure administrative accounts enforce MFA."
    category: "identity"
    severity: "high"
    requires:
      - "identity_config"
    max_evidence_age_hours: 168
    rule:
      engine: "yaml"
      quantifier: "all"
      all_of:
        - field: "mfa_enabled_for_admins"
          op: "eq"
          value: true
    citations:
      - source: "${escapedName} Privacy Framework"
        clause: "Section 1"
        excerpt: "Replace with the citation for this control."
    remediation: "Enable MFA for all privileged user accounts."
`,
      "utf8",
    );
    writeFileSync(
      join(target, "locales", "en.json"),
      JSON.stringify({ locale: "en", pack: name, notices: ["Not legal advice."] }, null, 2) + "\n",
      "utf8",
    );
    writeFileSync(
      join(target, "package.json"),
      JSON.stringify(
        {
          name: `sampati-country-pack-${kebab}`,
          version: "0.1.0",
          type: "module",
          license: "MIT",
          scripts: { test: "node --test tests/*.test.mjs" },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    writeScaffoldReadmeAndTest(target, "country", name);
    console.log(`Scaffolded country pack at ${target}`);
    return;
  }
  if (kind !== "platform" && kind !== "compliance") {
    throw new Error("Usage: sampati-sdk init <platform|compliance|country> <name> [--out dir]");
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
          test: "node --test tests/*.test.mjs",
          validate: "sampati-sdk validate .",
          audit: "sampati-sdk marketplace audit .",
        },
        dependencies: {
          "@sampati/sdk": SDK_VERSION,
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
name: "${escapedName}"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "node"
entrypoint: "dist/plugin.js"
command: ["node", "dist/plugin.js"]
description: "Platform evidence collector for ${escapedName}."
license: "MIT"
permissions:
  - scope: "read_only"
    reason: "Collect configuration metadata for compliance checks."
    read_only: true
# Declare exact outbound hosts before making network calls, e.g. ["api.example.com"].
# Network calls fail validation until hosts are declared; "*" is never allowed.
allowed_hosts: []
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
          resource_name: "${escapedName} default",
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
name: "${escapedName}"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls/controls.yaml"
description: "Compliance framework package for ${escapedName}."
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
      - source: "${escapedName}"
        clause: "Section 1"
        excerpt: "Replace with the citation for this control."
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
  writeScaffoldReadmeAndTest(target, kind, name);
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
  return getFlagValue(args, flag);
}


/**
 * Re-scan a generated/provided archive: entry types, link targets, names,
 * and file contents (shared audit rules). Throws naming entry + rule;
 * never prints secret values.
 */
function rescanArchive(archivePath: string): void {
  const listing = execFileSync("tar", ["-tvzf", resolve(archivePath)], {
    encoding: "utf8",
    maxBuffer: 8 * 1024 * 1024,
  });
  const entries: string[] = [];
  for (const line of listing.split(/\r?\n/).filter(Boolean)) {
    const type = line[0];
    // GNU tar -tv: mode owner/group size date time name [-> target|link to target]
    const match = /^\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+(.+)$/.exec(line);
    const rawName = match ? match[1] : line;
    const linkSplit = rawName.split(/ -> | link to /);
    const entry = linkSplit[0];
    entries.push(entry);
    if (type === "l" || type === "h") {
      throw new Error(
        `Refusing archive '${archivePath}': entry '${entry}' is a ${type === "l" ? "symlink" : "hardlink"} to '${linkSplit[1] ?? "?"}'; links must not ship in a plugin archive.`,
      );
    }
    if (type !== "-" && type !== "d") {
      throw new Error(
        `Refusing archive '${archivePath}': entry '${entry}' is a non-regular file (tar type '${type}').`,
      );
    }
    const problem = scanArchiveEntryName(entry);
    if (problem) {
      throw new Error(`Refusing archive '${archivePath}': ${problem}.`);
    }
  }
  // Content scan on what actually got packed.
  const extractDir = mkdtempSync(join(tmpdir(), "sampati-rescan-"));
  try {
    execFileSync("tar", ["-xzf", resolve(archivePath), "-C", extractDir, "--no-same-owner", "--no-same-permissions"], {
      maxBuffer: 8 * 1024 * 1024,
    });
    for (const entry of entries) {
      if (entry.endsWith("/")) continue;
      const full = join(extractDir, entry);
      if (!existsSync(full)) continue;
      let content: string;
      try {
        content = readFileSync(full, "utf8");
      } catch {
        continue;
      }
      const { findings } = scanContentForAudit(entry, content);
      const high = findings.filter((f) => f.severity === "high");
      if (high.length > 0) {
        throw new Error(
          `Refusing archive '${archivePath}': ${high.map((f) => `${f.file} [${f.rule_id}]`).join("; ")} (secret values are not printed).`,
        );
      }
    }
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
  }
}

function validateArchiveUrl(archiveUrl: string): void {
  const problem = validatePublicHttpsUrl(archiveUrl, "--archive-url");
  if (problem) throw new Error(problem);
  const path = new URL(archiveUrl).pathname.toLowerCase();
  if (!path.endsWith(".tgz") && !path.endsWith(".tar.gz")) {
    throw new Error(`--archive-url path must end with .tgz or .tar.gz (got '${path}')`);
  }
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

  const repoUrl = argValue(args, "--repo") ?? manifest.homepage ?? "";
  if (!repoUrl || /YOUR_ORG|YOUR_PLUGIN_REPO/i.test(repoUrl)) {
    throw new Error(
      "Repository URL is required. Pass --repo https://github.com/OWNER/REPO or configure git remote origin.",
    );
  }

  let commitSha = argValue(args, "--commit");
  if (!commitSha) {
    try {
      commitSha = execFileSync("git", ["-C", pluginDir, "rev-parse", "HEAD"], {
        encoding: "utf8",
      }).trim();
    } catch {
      throw new Error(
        "Unable to determine Git commit SHA. Commit your plugin changes or pass --commit <40-hex>.",
      );
    }
  }
  if (!/^[0-9a-f]{40}$/.test(commitSha)) {
    throw new Error(`Invalid commit SHA '${commitSha}': must be 40 lowercase hex characters.`);
  }

  const repoProblem = validatePublicHttpsUrl(repoUrl, "--repo");
  if (repoProblem) throw new Error(repoProblem);
  const providedArchiveUrl = argValue(args, "--archive-url");
  if (providedArchiveUrl) validateArchiveUrl(providedArchiveUrl);

  let archivePath = argValue(args, "--archive");
  if (!archivePath) {
    const outArchive = join(dirname(pluginDir), `${manifest.id}-v${manifest.version}.tgz`);
    execFileSync(
      "tar",
      [
        "--sort=name",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
        "--mtime=@0",
        "--mode=a+rX",
        "--exclude=node_modules",
        "--exclude=.git",
        "--exclude=.env",
        "--exclude=.env.*",
        "--exclude=*.pem",
        "--exclude=*.key",
        "--exclude=credentials*",
        "--exclude=.cache",
        "--exclude=__pycache__",
        "--exclude=*.tgz",
        "--exclude=*.log",
        "-C",
        dirname(pluginDir),
        "-czf",
        outArchive,
        basename(pluginDir),
      ],
      { env: { ...process.env, GZIP: "-n" } },
    );
    archivePath = outArchive;
    try {
      rescanArchive(archivePath);
    } catch (err) {
      // A rejected submit must not leave a half-built, submittable archive.
      rmSync(resolve(archivePath), { force: true });
      throw err;
    }
  } else {
    rescanArchive(archivePath);
  }
  const archiveSha256 = createHash("sha256").update(readFileSync(resolve(archivePath))).digest("hex");

  const archiveUrl =
    argValue(args, "--archive-url") ??
    `${repoUrl.replace(/\/$/, "")}/releases/download/v${manifest.version}/${basename(archivePath)}`;
  validateArchiveUrl(archiveUrl);

  const targetDir = join(outRoot, "plugins", manifest.id);
  mkdirSync(targetDir, { recursive: true });
  const listingPath = join(targetDir, "listing.json");
  const existing = existsSync(listingPath)
    ? (JSON.parse(readFileSync(listingPath, "utf8")) as {
        latest_verified_version?: string | null;
        author?: { name?: string; url?: string | null; contact?: string | null };
        versions?: Array<Record<string, unknown>>;
      })
    : null;

  if (existing?.versions?.some((v) => v.version === manifest.version)) {
    throw new Error(
      `Version '${manifest.version}' already exists in ${listingPath}. Bump manifest.yaml version before submitting a new release.`,
    );
  }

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
      name: manifest.author ?? existing?.author?.name ?? "Community Contributor",
      url: existing?.author?.url ?? repoUrl,
      ...(existing?.author?.contact ? { contact: existing.author.contact } : {}),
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
  if (!sub || sub === "--help" || sub === "-h") {
    const mktSpec = findCommandSpec("marketplace")!;
    console.log(formatCommandHelp(mktSpec));
    return;
  }
  const subSpec = findMarketplaceSubcommandSpec(sub);
  if (!subSpec) {
    console.error(
      `Unknown marketplace subcommand '${sub}'. Valid subcommands: ${MARKETPLACE_SUBCOMMAND_NAMES.join(", ")}`,
    );
    process.exit(1);
  }
  const rest = args.slice(1);
  if (rest.includes("--help") || rest.includes("-h")) {
    console.log(formatCommandHelp(subSpec, "sampati-sdk marketplace"));
    return;
  }
  validateCommandFlags(subSpec, rest);
  const outDir = argValue(rest, "--out") ?? "marketplace";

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


function handleSignCommand(args: string[]): void {
  if (args.includes("--generate-keypair")) {
    const outPrefix = argValue(args, "--out-prefix") ?? "sampati-signing-key";
    const keys = generateSigningKeyPair();
    writeFileSync(resolve(`${outPrefix}.private.pem`), keys.privateKeyPem, { encoding: "utf8", mode: 0o600 });
    writeFileSync(resolve(`${outPrefix}.public.pem`), keys.publicKeyPem, "utf8");
    console.log(JSON.stringify({ public_key: `${outPrefix}.public.pem`, private_key: `${outPrefix}.private.pem`, key_id: keys.keyFingerprintSha256 }, null, 2));
    console.error("Keep the private key secret; never commit it or pass it as a command-line value.");
    return;
  }
  const archive = args.find((a) => !a.startsWith("--"));
  const pluginId = argValue(args, "--plugin-id");
  const version = argValue(args, "--version");
  const publisherId = argValue(args, "--publisher") ?? "publisher";
  const privateKeyFile = argValue(args, "--private-key-file") ?? process.env.SAMPATI_SIGNING_KEY_FILE;
  const publicKeyFile = argValue(args, "--public-key-file");
  if (!archive || !pluginId || !version || !privateKeyFile || !publicKeyFile) {
    console.error(
      "Usage: sampati-sdk sign <archive.tgz> --plugin-id <id> --version <x.y.z> --publisher <id> --private-key-file <pem> --public-key-file <pem> [--out signature.json]\n" +
        "       sampati-sdk sign --generate-keypair [--out-prefix sampati-signing-key]\n" +
        "Private keys are read from a file (or SAMPATI_SIGNING_KEY_FILE), never from argv.",
    );
    process.exit(1);
  }
  const signature = signArtifact({
    artifactBytes: readFileSync(resolve(archive)),
    privateKeyPem: readFileSync(resolve(privateKeyFile), "utf8"),
    publicKeyPem: readFileSync(resolve(publicKeyFile), "utf8"),
    publisherId,
    pluginId,
    version,
  });
  const out = argValue(args, "--out");
  const json = JSON.stringify(signature, null, 2) + "\n";
  if (out) writeFileSync(resolve(out), json, "utf8");
  console.log(json.trim());
}

function handleVerifyCommand(args: string[]): void {
  const archive = args.find((a) => !a.startsWith("--"));
  const signatureFile = argValue(args, "--signature");
  const publicKeyFile = argValue(args, "--public-key-file");
  const pluginId = argValue(args, "--plugin-id");
  const version = argValue(args, "--version");
  if (!archive || !signatureFile || !publicKeyFile || !pluginId || !version) {
    console.error(
      "Usage: sampati-sdk verify <archive.tgz> --signature <signature.json> --public-key-file <pem> --plugin-id <id> --version <x.y.z> [--revocations <revocations.json>]",
    );
    process.exit(1);
  }
  let signature: Record<string, unknown>;
  try {
    signature = JSON.parse(readFileSync(resolve(signatureFile), "utf8")) as Record<string, unknown>;
  } catch {
    console.error("ERROR: signature file is not valid JSON (malformed signature metadata)");
    process.exit(1);
  }
  let revocationList;
  const revocationsFile = argValue(args, "--revocations");
  if (revocationsFile) {
    // Fail closed: a configured but unreadable/malformed revocation list
    // must never silently skip revocation checks.
    revocationList = parseRevocationList(readFileSync(resolve(revocationsFile), "utf8"));
  }
  const result = verifyArtifactSignature({
    artifactBytes: readFileSync(resolve(archive)),
    signature,
    trustedPublicKeyPem: readFileSync(resolve(publicKeyFile), "utf8"),
    pluginId,
    version,
    revocationList,
  });
  console.log(JSON.stringify(result, null, 2));
  if (!result.verified) process.exit(1);
}

function main(): void {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(formatTopLevelHelp());
    return;
  }
  if (cmd === "help") {
    const topic = args[1];
    if (!topic) {
      console.log(formatTopLevelHelp());
      return;
    }
    if (topic === "marketplace" && args[2]) {
      const subSpec = findMarketplaceSubcommandSpec(args[2]);
      if (!subSpec) {
        console.error(
          `Unknown marketplace subcommand '${args[2]}'. Valid subcommands: ${MARKETPLACE_SUBCOMMAND_NAMES.join(", ")}`,
        );
        process.exit(1);
      }
      console.log(formatCommandHelp(subSpec, "sampati-sdk marketplace"));
      return;
    }
    const topicSpec = findCommandSpec(topic);
    if (!topicSpec) {
      console.error(`Unknown command '${topic}'. Valid commands: ${CLI_COMMAND_NAMES.join(", ")}`);
      process.exit(1);
    }
    console.log(formatCommandHelp(topicSpec));
    return;
  }
  if (cmd === "--version" || cmd === "-v") {
    console.log(SDK_VERSION);
    return;
  }
  const spec = findCommandSpec(cmd);
  if (!spec) {
    console.error(`Unknown command '${cmd}'. Valid commands: ${CLI_COMMAND_NAMES.join(", ")}`);
    process.exit(1);
  }
  const cmdArgs = args.slice(1);
  if (cmd === "marketplace") {
    handleMarketplaceCommand(cmdArgs);
    return;
  }
  if (cmdArgs.includes("--help") || cmdArgs.includes("-h")) {
    console.log(formatCommandHelp(spec));
    return;
  }
  validateCommandFlags(spec, cmdArgs);

  if (cmd === "validate") {
    const dir = cmdArgs[0];
    if (!dir || dir.startsWith("-")) {
      console.error(formatCommandHelp(spec));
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
    const kind = cmdArgs[0] ?? "";
    const name = cmdArgs[1] ?? "";
    const outDir = argValue(cmdArgs, "--out") ?? ".";
    initPlugin(kind, name, outDir);
    return;
  }
  if (cmd === "mock-evidence") {
    const evType = cmdArgs[0] && !cmdArgs[0].startsWith("-") ? cmdArgs[0] : "identity_config";
    const count = Number(argValue(cmdArgs, "--count") ?? "1");
    const status = (argValue(cmdArgs, "--status") ?? "complete") as CollectionStatus;
    const outPath = argValue(cmdArgs, "--out");
    const records = generateMockEvidence({ evidenceType: evType, count, status });
    const json = JSON.stringify({ status, records }, null, 2) + "\n";
    if (outPath) {
      writeFileSync(resolve(outPath), json, "utf8");
      console.log(`Wrote ${records.length} mock evidence record(s) to ${resolve(outPath)}`);
    } else {
      console.log(json);
    }
    return;
  }
  if (cmd === "check") {
    const dir = cmdArgs[0];
    if (!dir || dir.startsWith("-")) {
      console.error(formatCommandHelp(spec));
      process.exit(1);
    }
    const manifest = yaml.load(
      readFileSync(join(resolve(dir), "manifest.yaml"), "utf8"),
    ) as PluginManifest;
    const report = checkPluginCompatibility(manifest, {
      targetCeVersion: argValue(cmdArgs, "--ce-version") ?? SDK_VERSION,
      supportedSdkVersion: argValue(cmdArgs, "--sdk-version"),
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.compatible) process.exit(1);
    return;
  }
  if (cmd === "run") {
    const dir = cmdArgs[0];
    if (!dir || dir.startsWith("-")) {
      console.error(formatCommandHelp(spec));
      process.exit(1);
    }
    const method = (argValue(cmdArgs, "--method") ?? "collect") as "manifest" | "health_check" | "collect";
    const cfgPath = argValue(cmdArgs, "--config");
    const config = cfgPath ? (JSON.parse(readFileSync(resolve(cfgPath), "utf8")) as Record<string, unknown>) : {};
    const secrets = loadStringRecordFile(argValue(cmdArgs, "--secrets-file"), "--secrets-file");
    console.error(`WARNING: ${PLAYGROUND_TRUST_WARNING}`);
    const trusted = cmdArgs.includes("--trust-local-code");
    if (!trusted && !process.stdin.isTTY) {
      console.error(
        "ERROR: non-interactive playground runs require --trust-local-code (explicit confirmation that you trust this plugin code).",
      );
      process.exit(1);
    }
    const res = runPluginPlayground({
      pluginDir: dir,
      method,
      config,
      secrets,
      trustLocalCode: trusted || Boolean(process.stdin.isTTY),
    });
    console.log(res.summary);
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }
  if (cmd === "dev") {
    const dir = cmdArgs[0];
    if (!dir || dir.startsWith("-")) {
      console.error(formatCommandHelp(spec));
      process.exit(1);
    }
    const method = (argValue(cmdArgs, "--method") ?? "manifest") as "manifest" | "health_check" | "collect";
    const cfgPath = argValue(cmdArgs, "--config");
    const config = cfgPath ? (JSON.parse(readFileSync(resolve(cfgPath), "utf8")) as Record<string, unknown>) : {};
    const secrets = loadStringRecordFile(argValue(cmdArgs, "--secrets-file"), "--secrets-file");
    if (cmdArgs.includes("--once")) {
      const ev = runDevOnce({ pluginDir: dir, method, config, secrets });
      console.log(JSON.stringify(ev, null, 2));
      if (!ev.validationOk || (ev.runResult && !ev.runResult.ok)) process.exit(1);
      return;
    }
    console.log(`Watching ${resolve(dir)} (Ctrl+C to exit)...`);
    watchPluginDev({
      pluginDir: dir,
      method,
      config,
      secrets,
      onEvent: (ev) => console.log(`[${ev.timestamp}] ${ev.triggerFile ?? "initial"}: ${ev.runResult?.summary ?? ev.validationErrors.join("; ")}`),
    });
    return;
  }
  if (cmd === "migrate") {
    const dir = cmdArgs[0];
    if (!dir || dir.startsWith("-")) {
      console.error(formatCommandHelp(spec));
      process.exit(1);
    }
    const manifest = yaml.load(
      readFileSync(join(resolve(dir), "manifest.yaml"), "utf8"),
    ) as PluginManifest;
    const report = analyzePluginMigration(manifest, argValue(cmdArgs, "--to") ?? "1.0.0");
    console.log(JSON.stringify(report, null, 2));
    if (report.required_changes.length > 0) process.exit(1);
    return;
  }
  if (cmd === "updates") {
    const regPath = cmdArgs[0] && !cmdArgs[0].startsWith("-") ? cmdArgs[0] : "marketplace/registry.json";
    const installedRaw = argValue(cmdArgs, "--installed") ?? "";
    const registry = JSON.parse(readFileSync(resolve(regPath), "utf8")) as MarketplaceRegistry;
    const installed = installedRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((pair) => {
        const [plugin_id, version] = pair.split("@");
        return { plugin_id, version: version || "0.0.0" };
      });
    console.log(JSON.stringify(checkPluginUpdates(registry, installed), null, 2));
    return;
  }
  if (cmd === "sign") {
    handleSignCommand(cmdArgs);
    return;
  }
  if (cmd === "verify") {
    handleVerifyCommand(cmdArgs);
    return;
  }
}

try {
  main();
} catch (err) {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`ERROR: ${msg}\nRun 'sampati-sdk --help' for usage.`);
  process.exit(1);
}
