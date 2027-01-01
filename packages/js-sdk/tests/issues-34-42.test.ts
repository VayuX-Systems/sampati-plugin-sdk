import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  auditPluginDirectory,
  checkPluginCompatibility,
  checkPluginUpdates,
  compareSemver,
  DEFAULT_SDK_VERSION,
  generateSigningKeyPair,
  hostMatchesAllowed,
  NetworkSandbox,
  parseRevocationList,
  runPluginPlayground,
  scanArchiveEntryName,
  scanContentForAudit,
  SDK_VERSION,
  signArtifact,
  validateAllowedHosts,
  validateControlObject,
  validateManifestObject,
  validateMarketplaceListing,
  validatePluginDirectory,
  validatePublicHttpsUrl,
  verifyArtifactSignature,
} from "../dist/index.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const CLI = join(SDK_ROOT, "packages", "js-sdk", "dist", "cli.js");
const FAKE_PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----\nZm9v\n-----END " + "PRIVATE KEY-----";
const FAKE_AWS_KEY = "AKIA" + "A".repeat(16);

function listing(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    plugin_id: "vendor.plugin",
    name: "Vendor Plugin",
    description: "Collects read-only vendor configuration evidence.",
    plugin_type: "platform",
    license: "MIT",
    repository: "https://github.com/vendor/plugin",
    homepage: null,
    author: { name: "Vendor Security" },
    latest_verified_version: "0.1.0",
    permissions: [{ scope: "metadata:read", reason: "Read metadata", read_only: true }],
    provides_evidence_types: ["vendor.settings"],
    versions: [
      {
        version: "0.1.0",
        commit_sha: "1".repeat(40),
        archive_url: "https://github.com/vendor/plugin/releases/download/v0.1.0/plugin.tgz",
        artifact_sha256: "2".repeat(64),
        manifest_sha256: "3".repeat(64),
        sdk_version: ">=0.1.0,<0.2.0",
        published_at: "2026-12-28T00:00:00Z",
        verification: {
          status: "verified",
          reviewed_by: "PragneshKumar S. Singh",
          reviewed_at: "2026-12-28T01:00:00Z",
          notes: "Reviewed pinned commit.",
        },
      },
    ],
    ...overrides,
  };
}

function withVerifiedReviewer(reviewer: string): Record<string, unknown> {
  const base = listing();
  const versions = base.versions as Array<Record<string, unknown>>;
  versions[0] = {
    ...versions[0],
    verification: {
      status: "verified",
      reviewed_by: reviewer,
      reviewed_at: "2026-12-28T01:00:00Z",
      notes: "Reviewed.",
    },
  };
  return base;
}

function writePlugin(
  root: string,
  manifestExtra = "",
  files: Record<string, string> = {},
): string {
  mkdirSync(root, { recursive: true });
  writeFileSync(
    join(root, "manifest.yaml"),
    `schema_version: "1.0.0"\nid: "vendor.plugin"\nname: "Vendor Plugin"\nversion: "0.1.0"\nplugin_type: "platform"\nsdk_version: ">=0.1.0,<0.2.0"\nruntime: "node"\nentrypoint: "plugin.js"\ncommand: ["node", "plugin.js"]\ndescription: "Vendor evidence collector plugin."\nlicense: "MIT"\nallowed_hosts: []\nprovides_evidence_types:\n  - "vendor.settings"\n${manifestExtra}`,
  );
  writeFileSync(
    join(root, "plugin.js"),
    "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{console.log(JSON.stringify({ok:true,result:{status:'complete',records:[],errors:[]}}))});\n",
  );
  for (const [name, content] of Object.entries(files)) {
    const full = join(root, name);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return root;
}

function compliancePlugin(root: string, controlsYaml: string, extra = ""): string {
  mkdirSync(join(root, "controls"), { recursive: true });
  writeFileSync(
    join(root, "manifest.yaml"),
    `schema_version: "1.0.0"\nid: "framework.test"\nname: "Test Framework"\nversion: "0.1.0"\nplugin_type: "compliance"\nsdk_version: ">=0.1.0,<0.2.0"\nruntime: "yaml"\nentrypoint: "controls/controls.yaml"\ndescription: "Test compliance framework plugin."\nlicense: "MIT"\nframework: "TEST"\nframework_version: "1.0.0"\nrequires_evidence_types:\n  - "vendor.settings"\n${extra}`,
  );
  writeFileSync(join(root, "controls", "controls.yaml"), controlsYaml);
  return root;
}

const CONTROL = (id: string, op = "eq", requires = "vendor.settings") => `controls:
  - schema_version: "1.0.0"
    control_id: "${id}"
    framework: "TEST"
    framework_version: "1.0.0"
    title: "Control ${id}"
    description: "Check a setting."
    category: "baseline"
    severity: "medium"
    requires: ["${requires}"]
    rule:
      engine: "yaml"
      quantifier: "all"
      all_of:
        - field: "enabled"
          op: "${op}"
          value: true
    remediation: "Enable it."
`;

// ---------- #34 CI/DCO gate ----------
test("#34 ci/dco/marketplace workflows trigger on PRs and pushes to Development and main", () => {
  const ci = readFileSync(join(SDK_ROOT, ".github/workflows/ci.yml"), "utf8");
  const dco = readFileSync(join(SDK_ROOT, ".github/workflows/dco.yml"), "utf8");
  const mv = readFileSync(join(SDK_ROOT, ".github/workflows/marketplace-verify.yml"), "utf8");
  const contributing = readFileSync(join(SDK_ROOT, "CONTRIBUTING.md"), "utf8");
  for (const wf of [ci, dco]) {
    assert.match(wf, /pull_request:/);
    assert.match(wf, /- Development/);
    assert.match(wf, /- main/);
  }
  // DCO covers every introduced commit, not HEAD~1 only. The range logic
  // lives in scripts/dco-check.sh so it is unit-tested directly.
  assert.match(dco, /pull_request\.base\.sha/);
  assert.match(dco, /event\.before/);
  assert.match(dco, /scripts\/dco-check\.sh/);
  const dcoScript = readFileSync(join(SDK_ROOT, "scripts/dco-check.sh"), "utf8");
  assert.match(dcoScript, /0000000000000000000000000000000000000000/);
  assert.match(dcoScript, /pr_base\.\.\$pr_head/);
  assert.doesNotMatch(dcoScript, /HEAD~1\.\.HEAD/);
  // Marketplace verification runs on listing PRs, not only tags/manual.
  assert.match(mv, /pull_request:/);
  assert.match(mv, /marketplace\/\*\*/);
  assert.match(contributing, /CI \/ DCO Gate Policy \(Option A\)/);
  assert.match(contributing, /Verify DCO Signed-off-by trailer/);
});

// ---------- #35 verified fail-closed ----------
test("#35 verified-non-allowlist-reviewer-fails-in-repo and allowlisted passes", () => {
  assert.equal(validateMarketplaceListing(listing()).valid, true);
  assert.equal(validateMarketplaceListing(withVerifiedReviewer("Random Person")).valid, false);
  assert.equal(validateMarketplaceListing(withVerifiedReviewer("maintainer-team")).valid, false);
  assert.equal(
    validateMarketplaceListing(withVerifiedReviewer("VayuX Systems Maintainers")).valid,
    false,
  );
  // Self-review: reviewer == author fails.
  assert.equal(validateMarketplaceListing(withVerifiedReviewer("Vendor Security")).valid, false);
  // Empty caller allowlist verifies nobody.
  assert.equal(validateMarketplaceListing(listing(), { maintainers: [] }).valid, false);
  // Future review date fails.
  const future = listing();
  (future.versions as Array<Record<string, unknown>>)[0] = {
    ...(future.versions as Array<Record<string, unknown>>)[0],
    verification: {
      status: "verified",
      reviewed_by: "PragneshKumar S. Singh",
      reviewed_at: "2999-01-01T00:00:00Z",
      notes: "x",
    },
  };
  assert.equal(validateMarketplaceListing(future).valid, false);
});

test("#35 verified check works from installed package and fails closed without allowlist", () => {
  const bundled = join(SDK_ROOT, "packages", "js-sdk", "dist", "maintainers.json");
  assert.equal(existsSync(bundled), true);
  assert.deepEqual(
    JSON.parse(readFileSync(bundled, "utf8")),
    JSON.parse(readFileSync(join(SDK_ROOT, "marketplace", "maintainers.json"), "utf8")),
  );
  const tmp = mkdtempSync(join(tmpdir(), "sampati-installed-"));
  try {
    const makeCopy = (dest: string, includeMaintainers: boolean) => {
      mkdirSync(dest, { recursive: true });
      cpSync(join(SDK_ROOT, "packages", "js-sdk", "package.json"), join(dest, "package.json"));
      cpSync(join(SDK_ROOT, "packages", "js-sdk", "dist"), join(dest, "dist"), { recursive: true });
      cpSync(join(SDK_ROOT, "packages", "js-sdk", "schemas"), join(dest, "schemas"), {
        recursive: true,
      });
      if (!includeMaintainers) rmSync(join(dest, "dist", "maintainers.json"), { force: true });
    };
    for (const dep of ["ajv", "argparse", "fast-deep-equal", "fast-uri", "js-yaml", "json-schema-traverse", "require-from-string"]) {
      cpSync(join(SDK_ROOT, "node_modules", dep), join(tmp, "node_modules", dep), {
        recursive: true,
        dereference: true,
      });
    }
    const probe = (label: string) =>
      `import { validateMarketplaceListing } from '@sampati/sdk'; const l=${JSON.stringify(withVerifiedReviewer("Random Person"))}; console.log(JSON.stringify({label:${JSON.stringify(label)},valid:validateMarketplaceListing(l).valid,errors:validateMarketplaceListing(l).errors}));`;
    makeCopy(join(tmp, "node_modules", "@sampati", "sdk"), true);
    writeFileSync(join(tmp, "probe.mjs"), probe("installed"));
    const out = JSON.parse(execFileSync("node", [join(tmp, "probe.mjs")], { encoding: "utf8" }));
    assert.equal(out.valid, false, JSON.stringify(out));

    makeCopy(join(tmp, "node_modules", "@sampati", "sdk"), false);
    writeFileSync(join(tmp, "probe2.mjs"), probe("missing-allowlist"));
    const out2 = JSON.parse(execFileSync("node", [join(tmp, "probe2.mjs")], { encoding: "utf8" }));
    assert.equal(out2.valid, false, JSON.stringify(out2));
    assert.match(out2.errors.join(" "), /fail closed|allowlist/i);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #36 submit packaging ----------
test("#36 submit rejects dangerous entries and archive urls, clean plugin passes reproducibly", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-submit-"));
  const submit = (pluginDir: string, extra: string[] = [], out = join(tmp, "marketplace")) =>
    spawnSync(
      "node",
      [CLI, "marketplace", "submit", pluginDir, "--repo", "https://github.com/community/plugin",
       "--commit", "1".repeat(40), "--out", out, ...extra],
      { encoding: "utf8" },
    );
  try {
    const cases: Array<[string, (dir: string) => void]> = [
      ["nested-tgz", (d) => writeFileSync(join(d, "bundle.tgz"), "x")],
      ["id-rsa", (d) => writeFileSync(join(d, "id_rsa"), "x")],
      ["p12", (d) => { mkdirSync(join(d, "certs")); writeFileSync(join(d, "certs", "client.p12"), "x"); }],
      ["pem-content", (d) => writeFileSync(join(d, "notes.txt"), FAKE_PRIVATE_KEY)],
      ["json-secret", (d) => writeFileSync(join(d, "config.json"), JSON.stringify({ k: FAKE_AWS_KEY }))],
      ["dotenv", (d) => writeFileSync(join(d, ".env"), "TOKEN=abc\n")],
      ["symlink", (d) => { const outside = join(tmp, "outside.txt"); writeFileSync(outside, "x"); symlinkSync(outside, join(d, "data.txt")); }],
      ["hardlink", (d) => { const outside = join(tmp, "outside2.txt"); writeFileSync(outside, "x"); linkSync(outside, join(d, "data2.txt")); }],
    ];
    for (const [name, plant] of cases) {
      const dir = writePlugin(join(tmp, `plugin-${name}`));
      plant(dir);
      const res = submit(dir, [], join(tmp, `out-${name}`));
      assert.notEqual(res.status, 0, `${name} should be rejected: ${res.stdout} ${res.stderr}`);
      assert.equal(existsSync(join(tmp, `vendor.plugin-v0.1.0.tgz`)), false, `${name} left archive`);
    }
    assert.match(scanArchiveEntryName("../evil.js") ?? "", /traversal/);
    assert.match(scanArchiveEntryName("/abs/plugin.js") ?? "", /absolute/);

    const clean = writePlugin(join(tmp, "plugin-clean"));
    for (const badUrl of [
      "http://github.com/community/plugin/releases/download/v0.1.0/plugin.tgz",
      "https://127.0.0.1/plugin.tgz",
      "https://127.1/plugin.tgz",
      "https://10.0.0.5/plugin.tgz",
      "https://[::1]/plugin.tgz",
      "https://[fd00::1]/plugin.tgz",
      "https://100.64.0.1/plugin.tgz",
      "https://user:pass@github.com/community/plugin.tgz",
      "file:///tmp/plugin.tgz",
    ]) {
      const res = submit(clean, ["--archive-url", badUrl], join(tmp, "out-badurl"));
      assert.notEqual(res.status, 0, `${badUrl} should be rejected`);
    }
    const ok1 = submit(clean, ["--archive-url", "https://github.com/community/plugin/releases/download/v0.1.0/plugin.tgz"], join(tmp, "out-ok1"));
    assert.equal(ok1.status, 0, ok1.stderr);
    const archive = join(tmp, "vendor.plugin-v0.1.0.tgz");
    assert.equal(existsSync(archive), true);
    const hash1 = createHash("sha256").update(readFileSync(archive)).digest("hex");
    const past = new Date("2020-01-01T00:00:00Z");
    utimesSync(join(clean, "plugin.js"), past, past);
    utimesSync(join(clean, "manifest.yaml"), past, past);
    const ok2 = submit(clean, [], join(tmp, "out-ok2"));
    assert.equal(ok2.status, 0, ok2.stderr);
    const hash2 = createHash("sha256").update(readFileSync(archive)).digest("hex");
    assert.equal(hash1, hash2, "two-run archive hash must be identical");

    // Re-scan rejects a hand-built bad tarball even when the plugin dir is clean.
    const badRoot = join(tmp, "badpkg");
    mkdirSync(join(badRoot, "plugin"), { recursive: true });
    writeFileSync(join(badRoot, "plugin", "notes.txt"), FAKE_PRIVATE_KEY);
    const badTar = join(tmp, "bad.tgz");
    execFileSync("tar", ["-czf", badTar, "-C", badRoot, "plugin"]);
    const rescan = submit(clean, ["--archive", badTar], join(tmp, "out-rescan"));
    assert.notEqual(rescan.status, 0, "rescan should reject bad tarball");
    assert.doesNotMatch(rescan.stderr + rescan.stdout, /BEGIN .*PRIVATE KEY/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #37 validator semantics ----------
test("#37 validator rejects unknown op, nested controls counted, entrypoint and cross-checks", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-validator-"));
  try {
    const badOp = compliancePlugin(join(tmp, "badop"), CONTROL("T-1", "definitely-not-real"));
    assert.equal(validatePluginDirectory(badOp).valid, false);
    assert.equal(
      validateControlObject(JSON.parse(JSON.stringify({
        schema_version: "1.0.0", control_id: "T-1", framework: "TEST", framework_version: "1.0.0",
        title: "t", description: "d", severity: "medium", requires: ["vendor.settings"],
        rule: { engine: "yaml", all_of: [{ field: "x", op: "nope", value: true }] },
        remediation: "fix",
      }))).valid,
      false,
    );
    for (const op of ["eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains", "not_contains", "regex", "exists", "not_exists"]) {
      const dir = compliancePlugin(join(tmp, `op-${op}`), CONTROL("T-1", op));
      assert.equal(validatePluginDirectory(dir).valid, true, `op ${op} should pass`);
    }
    const nested = compliancePlugin(join(tmp, "nested"), CONTROL("T-1"));
    mkdirSync(join(nested, "controls", "sub"), { recursive: true });
    writeFileSync(join(nested, "controls", "sub", "extra.yaml"), CONTROL("T-2"));
    const nestedReport = validatePluginDirectory(nested);
    assert.equal(nestedReport.valid, true, nestedReport.errors.join("; "));
    assert.equal(nestedReport.metadata.controls_validated, 2);

    const dup = compliancePlugin(join(tmp, "dup"), CONTROL("T-1"));
    mkdirSync(join(dup, "controls", "sub"), { recursive: true });
    writeFileSync(join(dup, "controls", "sub", "extra.yaml"), CONTROL("T-1"));
    assert.equal(validatePluginDirectory(dup).valid, false);

    const undeclared = compliancePlugin(join(tmp, "undeclared"), CONTROL("T-1", "eq", "other.evidence"));
    const undeclaredReport = validatePluginDirectory(undeclared);
    assert.equal(undeclaredReport.valid, false);
    assert.match(undeclaredReport.errors.join(" "), /not declared/);

    const manifest = (over: Record<string, unknown>) => ({
      schema_version: "1.0.0", id: "vendor.plugin", name: "Vendor", version: "0.1.0",
      plugin_type: "platform", entrypoint: "plugin.js", runtime: "node",
      description: "Vendor collector.", provides_evidence_types: ["vendor.settings"], ...over,
    });
    assert.equal(validateManifestObject(manifest({ entrypoint: "/abs/plugin.js" })).valid, false);
    assert.equal(validateManifestObject(manifest({ entrypoint: "../outside.js" })).valid, false);
    assert.equal(validateManifestObject(manifest({ entrypoint: "a/../../b.js" })).valid, false);
    assert.equal(
      validateManifestObject(manifest({ permissions: [{ scope: "metadata:read", reason: "r", read_only: false }] })).valid,
      false,
    );
    assert.equal(
      validateManifestObject(manifest({ permissions: [{ scope: "network:egress", reason: "r", read_only: true }], allowed_hosts: [] })).valid,
      false,
    );
    const missing = writePlugin(join(tmp, "missing-entry"));
    rmSync(join(missing, "plugin.js"));
    assert.equal(validatePluginDirectory(missing).valid, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #38 audit scanner ----------
test("#38 audit flags secrets in any file type, node_modules, dangerous APIs, suppressions", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-audit-"));
  try {
    const dir = writePlugin(join(tmp, "plugin"), "", {
      "config.json": JSON.stringify({ k: FAKE_AWS_KEY }),
      "config.yaml": `note: "${FAKE_AWS_KEY}"\n`,
      settings: FAKE_PRIVATE_KEY,
      "src/net.js": "await fetch('https://evil.example.net');\nconst p = '~/.aws/credentials';\nimport keytar from 'keytar';\nconst f = \"fet\" + \"ch\";\nf('x');\n",
      "node_modules/pkg/index.js": `const k = "${FAKE_AWS_KEY}";\n`,
    });
    const report = auditPluginDirectory(dir);
    assert.equal(report.passed, false);
    const files = report.findings.map((f) => f.file);
    for (const expected of ["config.json", "config.yaml", "settings", "node_modules/pkg/index.js"]) {
      assert.ok(files.includes(expected), `expected finding in ${expected}: ${files.join(",")}`);
    }
    assert.ok(report.findings.some((f) => f.rule_id === "RAW_NETWORK"));
    assert.ok(report.findings.some((f) => f.rule_id === "CREDENTIAL_PATH"));
    assert.ok(report.findings.some((f) => f.rule_id === "KEYRING_ACCESS"));
    assert.match(report.coverage, /scanned \d+ files/);
    const concatenated = scanContentForAudit("src/x.js", 'const f = "fet" + "ch"; f("https://evil.example.net");\n');
    // Normalisation joins the split identifier; direct concatenated call also flags:
    const concatenatedCall = scanContentForAudit("src/y.js", '"fet" + "ch"("https://evil.example.net");\n');
    assert.ok(concatenatedCall.findings.some((f) => f.rule_id === "RAW_NETWORK"));
    void concatenated;
    assert.doesNotMatch(JSON.stringify(report.findings), new RegExp(FAKE_AWS_KEY));

    const suppressed = writePlugin(join(tmp, "suppressed"), "", {
      "src/a.js": "// sampati-audit-disable-next-line RAW_NETWORK -- reviewed: SDK sandbox wraps this call\nfetch('https://api.example.com');\n",
      "src/b.js": "// sampati-audit-disable-next-line RAW_NETWORK\nfetch('https://api.example.com');\n",
      "src/c.js": `// sampati-audit-disable-next-line SECRET_LITERAL -- please\nconst k = "${FAKE_AWS_KEY}";\n`,
      "src/d.js": "// sampati-audit-disable-next-line RAW_NETWORK -- stale\nconst x = 1;\n",
    });
    const supReport = auditPluginDirectory(suppressed);
    assert.equal(supReport.suppressions.length, 1);
    assert.ok(supReport.findings.some((f) => f.file === "src/b.js" && f.rule_id === "RAW_NETWORK"));
    assert.ok(supReport.findings.some((f) => f.file === "src/c.js" && f.rule_id === "SECRET_LITERAL"));
    assert.ok(supReport.findings.some((f) => f.rule_id === "STALE_SUPPRESSION"));

    const clean = writePlugin(join(tmp, "clean"));
    const cleanReport = auditPluginDirectory(clean);
    assert.equal(cleanReport.passed, true, JSON.stringify(cleanReport.findings));
    assert.match(cleanReport.coverage, /scanned/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #39 signing ----------
test("#39 signatures bind plugin/version/hash, legacy and revoked rejected, CLI roundtrip", () => {
  const keys = generateSigningKeyPair();
  const bytes = Buffer.from("archive-bytes");
  const sig = signArtifact({
    artifactBytes: bytes, privateKeyPem: keys.privateKeyPem, publicKeyPem: keys.publicKeyPem,
    publisherId: "vendor", pluginId: "vendor.plugin", version: "0.1.0",
  });
  const verify = (over: Record<string, unknown> = {}) =>
    verifyArtifactSignature({
      artifactBytes: bytes, signature: sig, trustedPublicKeyPem: keys.publicKeyPem,
      pluginId: "vendor.plugin", version: "0.1.0", ...over,
    } as never);
  assert.equal(verify().verified, true);
  assert.equal(verify({ pluginId: "other.plugin" }).status, "plugin-mismatch");
  assert.equal(verify({ version: "0.1.1" }).status, "version-mismatch");
  assert.equal(verify({ artifactBytes: Buffer.from("tampered") }).status, "hash-mismatch");
  assert.equal(
    verify({ signature: { algorithm: "ed25519", artifact_sha256: sig.artifact_sha256, signature_base64: sig.signature_base64, signed_at: sig.signed_at, publisher_id: "vendor", key_fingerprint_sha256: sig.key_id } }).status,
    "legacy-signature",
  );
  assert.equal(verify({ revokedKeyFingerprints: [keys.keyFingerprintSha256] }).status, "revoked-key");
  const sigHash = createHash("sha256").update(Buffer.from(sig.signature_base64, "base64")).digest("hex");
  assert.equal(verify({ revocationList: { revoked_signature_sha256: [sigHash] } }).status, "revoked-signature");
  assert.equal(verify({ signature: { garbage: true } }).verified, false);
  assert.equal(verify({ signature: { ...sig, signature_base64: "!!!not-base64!!!" } }).status, "malformed");
  assert.throws(() => parseRevocationList("{nope"), /fail closed/);

  const tmp = mkdtempSync(join(tmpdir(), "sampati-sign-"));
  try {
    writeFileSync(join(tmp, "plugin.tgz"), bytes);
    writeFileSync(join(tmp, "private.pem"), keys.privateKeyPem);
    writeFileSync(join(tmp, "public.pem"), keys.publicKeyPem);
    execFileSync("node", [CLI, "sign", join(tmp, "plugin.tgz"), "--plugin-id", "vendor.plugin",
      "--version", "0.1.0", "--publisher", "vendor", "--private-key-file", join(tmp, "private.pem"),
      "--public-key-file", join(tmp, "public.pem"), "--out", join(tmp, "sig.json")]);
    const okRes = spawnSync("node", [CLI, "verify", join(tmp, "plugin.tgz"), "--signature", join(tmp, "sig.json"),
      "--public-key-file", join(tmp, "public.pem"), "--plugin-id", "vendor.plugin", "--version", "0.1.0"], { encoding: "utf8" });
    assert.equal(okRes.status, 0, okRes.stderr);
    const badRes = spawnSync("node", [CLI, "verify", join(tmp, "plugin.tgz"), "--signature", join(tmp, "sig.json"),
      "--public-key-file", join(tmp, "public.pem"), "--plugin-id", "other.plugin", "--version", "0.1.0"], { encoding: "utf8" });
    assert.notEqual(badRes.status, 0);
    writeFileSync(join(tmp, "bad-sig.json"), "{truncated");
    const malformed = spawnSync("node", [CLI, "verify", join(tmp, "plugin.tgz"), "--signature", join(tmp, "bad-sig.json"),
      "--public-key-file", join(tmp, "public.pem"), "--plugin-id", "vendor.plugin", "--version", "0.1.0"], { encoding: "utf8" });
    assert.notEqual(malformed.status, 0);
    assert.doesNotMatch(malformed.stderr + malformed.stdout, /\n\s+at\s+/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #40 allowed_hosts ----------
test("#40 allowed_hosts grammar, matcher, https and redirect re-validation", async () => {
  assert.ok(validateAllowedHosts(["*"]).length > 0);
  assert.ok(validateAllowedHosts(["https://api.example.com/path"]).length > 0);
  assert.ok(validateAllowedHosts(["*.com"]).length > 0);
  assert.ok(validateAllowedHosts(["*.co.in"]).length > 0);
  assert.ok(validateAllowedHosts(["localhost"]).length > 0);
  assert.ok(validateAllowedHosts(["127.0.0.1"]).length > 0);
  assert.ok(validateAllowedHosts(["10.0.0.5"]).length > 0);
  assert.deepEqual(validateAllowedHosts(["api.example.com", "*.example.com"]), []);
  assert.equal(hostMatchesAllowed("other.example.com", ["api.example.com"]), false);
  assert.equal(hostMatchesAllowed("badexample.com", ["example.com"]), false);
  assert.equal(hostMatchesAllowed("example.com.evil.com", ["example.com"]), false);
  assert.equal(hostMatchesAllowed("api.example.com", ["*.example.com"]), true);
  assert.equal(hostMatchesAllowed("example.com", ["*.example.com"]), false);
  assert.equal(hostMatchesAllowed("a.b.example.com", ["*.example.com"]), false);
  assert.equal(hostMatchesAllowed("API.EXAMPLE.COM.", ["api.example.com"]), true);
  assert.ok(validatePublicHttpsUrl("https://127.1/x.tgz") !== null);
  assert.ok(validatePublicHttpsUrl("https://2130706433/x.tgz") !== null);

  const sandbox = new NetworkSandbox(["api.example.com"]);
  assert.throws(() => sandbox.assertAllowed("http://api.example.com/x"));
  const redirectFetch = async (url: string) => {
    if (new URL(url).hostname === "api.example.com") {
      return { status: 302, headers: new Headers({ location: "https://evil.example.net/x" }) } as Response;
    }
    return { status: 200, headers: new Headers() } as Response;
  };
  await assert.rejects(() => sandbox.wrapFetch(redirectFetch as never)("https://api.example.com/x"));
  const downgradeFetch = async () =>
    ({ status: 302, headers: new Headers({ location: "http://api.example.com/x" }) }) as Response;
  await assert.rejects(() => sandbox.wrapFetch(downgradeFetch as never)("https://api.example.com/x"));

  const tmp = mkdtempSync(join(tmpdir(), "sampati-scaffold-"));
  try {
    execFileSync("node", [CLI, "init", "platform", "Host Check", "--out", tmp]);
    const manifest = readFileSync(join(tmp, "sampati-plugin-host-check", "manifest.yaml"), "utf8");
    assert.match(manifest, /allowed_hosts: \[\]/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #41 playground ----------
test("#41 playground identity, env strip, caps, timeout, redaction, trust flag", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-playground-"));
  try {
    const unidentified = join(tmp, "empty");
    mkdirSync(unidentified, { recursive: true });
    writeFileSync(join(unidentified, "plugin.js"), "require('fs').writeFileSync('ran.txt','x')");
    const refused = runPluginPlayground({ pluginDir: unidentified, trustLocalCode: true });
    assert.equal(refused.ok, false);
    assert.equal(refused.failure_kind, "unidentified-plugin");
    assert.equal(existsSync(join(unidentified, "ran.txt")), false);

    const dir = writePlugin(join(tmp, "plugin"));
    const ok = runPluginPlayground({ pluginDir: dir, trustLocalCode: true });
    assert.equal(ok.ok, true, ok.summary);
    assert.match(ok.summary, /vendor\.plugin v0\.1\.0 sha256:[0-9a-f]{12}/);

    process.env.SENTINEL_SECRET_XYZ = "sentinel-value-123";
    const envDir = writePlugin(join(tmp, "envplugin"), "", {
      "plugin.js": "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{console.log(JSON.stringify({ok:true,result:{status:'complete',records:[],errors:[],env:process.env.SENTINEL_SECRET_XYZ??'absent'}}))});\n",
    });
    const envRes = runPluginPlayground({ pluginDir: envDir, trustLocalCode: true });
    assert.doesNotMatch(JSON.stringify(envRes), /sentinel-value-123/);
    delete process.env.SENTINEL_SECRET_XYZ;

    const loopDir = writePlugin(join(tmp, "loop"), "", { "plugin.js": "while(true){}\n" });
    const timeout = runPluginPlayground({ pluginDir: loopDir, trustLocalCode: true, timeoutMs: 300 });
    assert.equal(timeout.failure_kind, "timeout");

    const loudDir = writePlugin(join(tmp, "loud"), "", {
      "plugin.js": "console.log('x'.repeat(200000));\n",
    });
    const capped = runPluginPlayground({ pluginDir: loudDir, trustLocalCode: true, maxOutputBytes: 10000 });
    assert.equal(capped.failure_kind, "output-cap");

    const stdinCapped = runPluginPlayground({
      pluginDir: dir, trustLocalCode: true, maxStdinBytes: 100,
      config: { blob: "x".repeat(5000) },
    });
    assert.equal(stdinCapped.failure_kind, "stdin-cap");

    const leakDir = writePlugin(join(tmp, "leak"), "", {
      "plugin.js": `let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{console.log(JSON.stringify({ok:false,error:'failed with ${FAKE_AWS_KEY} at '+(process.env.HOME??'')+'/secret'}))});\n`,
    });
    const leak = runPluginPlayground({ pluginDir: leakDir, trustLocalCode: true });
    assert.doesNotMatch(JSON.stringify(leak), new RegExp(FAKE_AWS_KEY));

    const cliRes = spawnSync("node", [CLI, "run", dir], { encoding: "utf8", input: "" });
    assert.notEqual(cliRes.status, 0);
    assert.match(cliRes.stderr, /trust-local-code/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------- #42 compatibility / updates ----------
test("#42 compat range rule, detail text, prerelease ordering, security_fix", () => {
  const manifest = {
    id: "github.org", name: "GitHub", version: "0.1.0", plugin_type: "platform" as const,
    entrypoint: "plugin.js", description: "GitHub collector.", schema_version: "1.0.0",
    sdk_version: ">=0.1.0,<0.2.0", runtime: "node" as const,
    permissions: [{ scope: "metadata:read", reason: "r", read_only: true }],
  };
  const future = checkPluginCompatibility(manifest, { targetCeVersion: "0.1.9" });
  assert.equal(future.compatible, true, JSON.stringify(future.checks));
  const out = checkPluginCompatibility(manifest, { targetCeVersion: "0.2.0" });
  assert.equal(out.compatible, false);
  const sdkCheck = out.checks.find((c) => c.name === "sdk_version");
  assert.match(sdkCheck?.detail ?? "", /NOT supported/);
  assert.match(sdkCheck?.detail ?? "", />=0\.1\.0,<0\.2\.0/);
  for (const check of out.checks.filter((c) => !c.ok)) {
    assert.doesNotMatch(check.detail, /(?<!NOT )is supported/);
  }
  const badRuntime = checkPluginCompatibility(
    { ...manifest, runtime: "cobol" as never },
    { targetCeVersion: "0.1.9" },
  );
  assert.match(badRuntime.checks.find((c) => c.name === "runtime")?.detail ?? "", /NOT supported/);

  assert.ok(compareSemver("0.1.1-beta", "0.1.1") < 0);
  assert.ok(compareSemver("0.1.1-beta.2", "0.1.1-beta.1") > 0);
  assert.ok(compareSemver("0.1.1-beta.10", "0.1.1-beta.2") > 0);
  assert.ok(compareSemver("0.1.1-alpha", "0.1.1-beta") < 0);
  assert.equal(compareSemver("0.1.1+build1", "0.1.1+build2"), 0);

  const pkg = JSON.parse(readFileSync(join(SDK_ROOT, "packages", "js-sdk", "package.json"), "utf8"));
  assert.equal(DEFAULT_SDK_VERSION, pkg.version);
  assert.equal(SDK_VERSION, pkg.version);

  const secListing = listing({ latest_verified_version: null });
  const versions = secListing.versions as Array<Record<string, unknown>>;
  versions[0] = {
    ...versions[0], update_type: "security_fix", security_fix: true,
    verification: { status: "pending", reviewed_by: null, reviewed_at: null, notes: "pending" },
  };
  assert.equal(validateMarketplaceListing(secListing).valid, true);
  const badType = listing({ latest_verified_version: null });
  (badType.versions as Array<Record<string, unknown>>)[0] = {
    ...(badType.versions as Array<Record<string, unknown>>)[0],
    update_type: "invented_type",
    verification: { status: "pending", reviewed_by: null, reviewed_at: null, notes: "pending" },
  };
  assert.equal(validateMarketplaceListing(badType).valid, false);

  const notices = checkPluginUpdates(
    {
      schema_version: "1.0.0", generated_at: "2026-12-28T00:00:00Z",
      security_policy: { requires_maintainer_review: true, requires_commit_sha_pin: true, requires_sha256_integrity: true, update_policy: "pin" },
      plugins: [{
        ...(secListing as never),
        latest_verified_version: "0.1.0",
        versions: [{
          ...(versions[0] as never),
          verification: { status: "verified", reviewed_by: "PragneshKumar S. Singh", reviewed_at: "2026-12-28T00:00:00Z" },
        }],
      }],
    } as never,
    [{ plugin_id: "vendor.plugin", version: "0.0.9" }],
  );
  assert.equal(notices[0].severity, "security");
});
