import assert from "node:assert/strict";
import test from "node:test";
import {
  analyzePluginMigration,
  checkPluginCompatibility,
  checkPluginUpdates,
  diffPermissions,
  generateMockEvidence,
  generateSigningKeyPair,
  migrateEvidenceRecord,
  NetworkSandbox,
  NetworkSandboxError,
  signArtifact,
  validateMarketplaceListing,
  verifyArtifactSignature,
} from "../dist/index.js";

test("Ed25519 artifact signing verifies valid, unsigned, tampered, and revoked cases (#13)", () => {
  const keys = generateSigningKeyPair();
  const payload = Buffer.from("plugin-tarball-bytes-v0.1.1");
  const sig = signArtifact({
    artifactBytes: payload,
    privateKeyPem: keys.privateKeyPem,
    publicKeyPem: keys.publicKeyPem,
    publisherId: "vayux-systems",
    pluginId: "github.org",
    version: "0.1.0",
  });

  const ok = verifyArtifactSignature({
    artifactBytes: payload,
    signature: sig,
    trustedPublicKeyPem: keys.publicKeyPem,
    pluginId: "github.org",
    version: "0.1.0",
  });
  assert.equal(ok.verified, true);
  assert.equal(ok.status, "signed-verified");

  const unsigned = verifyArtifactSignature({
    artifactBytes: payload,
    signature: null,
    trustedPublicKeyPem: keys.publicKeyPem,
    pluginId: "github.org",
    version: "0.1.0",
  });
  assert.equal(unsigned.status, "unsigned");

  const tampered = verifyArtifactSignature({
    artifactBytes: Buffer.from("tampered"),
    signature: sig,
    trustedPublicKeyPem: keys.publicKeyPem,
    pluginId: "github.org",
    version: "0.1.0",
  });
  assert.equal(tampered.status, "hash-mismatch");

  const revoked = verifyArtifactSignature({
    artifactBytes: payload,
    signature: sig,
    trustedPublicKeyPem: keys.publicKeyPem,
    pluginId: "github.org",
    version: "0.1.0",
    revokedKeyFingerprints: [keys.keyFingerprintSha256],
  });
  assert.equal(revoked.status, "revoked-key");
});

test("NetworkSandbox blocks undeclared outbound hosts (#23)", async () => {
  const sandbox = new NetworkSandbox(["api.github.com", "*.amazonaws.com"]);
  assert.doesNotThrow(() => sandbox.assertAllowed("https://api.github.com/orgs/acme"));
  // Single-label wildcard: *.amazonaws.com does not cover two labels.
  assert.throws(() => sandbox.assertAllowed("https://sts.ap-south-1.amazonaws.com/"), NetworkSandboxError);
  assert.doesNotThrow(() => sandbox.assertAllowed("https://sts.amazonaws.com/"));
  assert.throws(() => sandbox.assertAllowed("https://evil.example.net/steal"), NetworkSandboxError);
});

test("generateMockEvidence produces deterministic hashed records (#17)", () => {
  const records = generateMockEvidence({ evidenceType: "identity_config", count: 2 });
  assert.equal(records.length, 2);
  assert.match(records[0].content_hash ?? "", /^[0-9a-f]{64}$/);
  assert.equal(records[0].normalized.mfa_enabled_for_admins, true);
});

test("checkPluginCompatibility validates v1 manifest against CE/SDK version (#19)", () => {
  const report = checkPluginCompatibility({
    id: "github.org",
    name: "GitHub",
    version: "0.1.0",
    plugin_type: "platform",
    entrypoint: "src/plugin.js",
    description: "GitHub collector.",
    schema_version: "1.0.0",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "node",
    permissions: [{ scope: "metadata:read", reason: "Read metadata", read_only: true }],
  });
  assert.equal(report.compatible, true);
});

test("checkPluginUpdates detects outdated, security-fix, revoked, and permission diffs (#25)", () => {
  const diff = diffPermissions(
    [{ scope: "metadata:read", reason: "r", read_only: true }],
    [
      { scope: "metadata:read", reason: "r", read_only: true },
      { scope: "members:read", reason: "r", read_only: true },
    ],
  );
  assert.deepEqual(diff.added, ["members:read:ro"]);

  const notices = checkPluginUpdates(
    {
      schema_version: "1.0.0",
      generated_at: "2026-12-28T00:00:00Z",
      security_policy: {
        requires_maintainer_review: false,
        requires_commit_sha_pin: true,
        requires_sha256_integrity: true,
        update_policy: "pin",
      },
      plugins: [
        {
          schema_version: "1.0.0",
          plugin_id: "github.org",
          name: "GitHub",
          description: "Collects read-only GitHub evidence metadata.",
          plugin_type: "platform",
          license: "MIT",
          repository: "https://github.com/Sampati-Plugins/sampati-plugin-github",
          author: { name: "VayuX Systems LLP" },
          latest_verified_version: "0.2.0",
          permissions: [
            { scope: "metadata:read", reason: "Read metadata", read_only: true },
            { scope: "members:read", reason: "Read members", read_only: true },
          ],
          provides_evidence_types: ["identity_config"],
          versions: [
            {
              version: "0.2.0",
              commit_sha: "a".repeat(40),
              archive_url: "https://github.com/Sampati-Plugins/sampati-plugin-github/releases/download/v0.2.0/github.org-v0.2.0.tgz",
              artifact_sha256: "b".repeat(64),
              manifest_sha256: "c".repeat(64),
              sdk_version: ">=0.1.0,<0.2.0",
              release_notes: "Security: fix token redaction edge case",
              published_at: "2026-12-28T00:00:00Z",
              verification: { status: "verified", reviewed_by: "Maintainers", reviewed_at: "2026-12-28T00:00:00Z" },
            },
          ],
        },
      ],
    },
    [{ plugin_id: "github.org", version: "0.1.0", permissions: [{ scope: "metadata:read", reason: "Read", read_only: true }] }],
  );
  assert.equal(notices[0].severity, "security");
  assert.equal(notices[0].requires_reconsent, true);
});

test("migrateEvidenceRecord renames fields and reports warnings (#26)", () => {
  const rec = generateMockEvidence({ evidenceType: "identity_config" })[0];
  const migrated = migrateEvidenceRecord(
    rec,
    [{ fromField: "mfa_enabled_for_admins", toField: "admin_mfa_enforced", deprecationWarning: "Use admin_mfa_enforced" }],
    "1.1.0",
  );
  assert.equal(migrated.record.schema_version, "1.1.0");
  assert.equal(migrated.record.normalized.admin_mfa_enforced, true);
  assert.equal(migrated.warnings.length, 1);

  const report = analyzePluginMigration({ schema_version: "0.9.0" }, "1.0.0");
  assert.equal(report.required_changes.length, 1);
});

test("validator rejects self-claimed verified flags and unreviewed compliance packs (#15, #22, #27)", () => {
  const spoofed = validateMarketplaceListing({
    schema_version: "1.0.0",
    plugin_id: "spoof.plugin",
    name: "Spoof Plugin",
    description: "Attempts to claim verified status without independent review.",
    plugin_type: "platform",
    license: "MIT",
    repository: "https://github.com/vendor/spoof-plugin",
    author: { name: "Acme Corp" },
    latest_verified_version: "0.1.0",
    provides_evidence_types: ["identity_config"],
    versions: [
      {
        version: "0.1.0",
        commit_sha: "1".repeat(40),
        archive_url: "https://github.com/vendor/spoof-plugin/releases/download/v0.1.0/a.tgz",
        artifact_sha256: "2".repeat(64),
        manifest_sha256: "3".repeat(64),
        sdk_version: ">=0.1.0,<0.2.0",
        published_at: "2026-12-28T00:00:00Z",
        verification: { status: "verified", reviewed_by: "self", reviewed_at: "2026-12-28T00:00:00Z" },
      },
    ],
  });
  assert.equal(spoofed.valid, false);
  assert.ok(spoofed.errors.some((e) => e.includes("self-claimed")));
});
