import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  validateManifestObject,
  validateMarketplaceListing,
  validatePluginDirectory,
} from "../dist/index.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const KNOWN = ["IAM-07", "DAT-01", "LOG-02"];

function platformManifest(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    id: "vendor.plugin",
    name: "Vendor Plugin",
    version: "0.1.0",
    plugin_type: "platform",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "node",
    entrypoint: "plugin.js",
    description: "Vendor evidence collector plugin.",
    license: "MIT",
    provides_evidence_types: ["vendor.settings"],
    ...over,
  };
}

function complianceManifest(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    id: "framework.vendor",
    name: "Vendor Framework",
    version: "0.1.0",
    plugin_type: "compliance",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "yaml",
    entrypoint: "controls/controls.yaml",
    description: "Vendor compliance pack for testing.",
    license: "MIT",
    framework: "VENDOR",
    framework_version: "1.0.0",
    requires_evidence_types: ["vendor.settings"],
    ...over,
  };
}

const CONTROLS_YAML = `controls:
  - schema_version: "1.0.0"
    control_id: "VENDOR-001"
    framework: "VENDOR"
    framework_version: "1.0.0"
    title: "Require MFA"
    description: "Verify MFA is enabled."
    category: "identity"
    severity: "high"
    requires: ["vendor.settings"]
    rule:
      engine: "yaml"
      quantifier: "all"
      all_of:
        - field: "mfa_enabled"
          op: "eq"
          value: true
    remediation: "Enable MFA."
`;

function writeCompliancePack(
  dir: string,
  manifestExtra: string,
  mappingsYaml: string | null,
): string {
  mkdirSync(join(dir, "controls"), { recursive: true });
  writeFileSync(
    join(dir, "manifest.yaml"),
    `schema_version: "1.0.0"
id: "framework.vendor"
name: "Vendor Framework"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls/controls.yaml"
description: "Vendor compliance pack for testing."
license: "MIT"
framework: "VENDOR"
framework_version: "1.0.0"
requires_evidence_types: ["vendor.settings"]
${manifestExtra}`,
  );
  writeFileSync(join(dir, "controls", "controls.yaml"), CONTROLS_YAML);
  if (mappingsYaml !== null) {
    writeFileSync(join(dir, "mappings.yaml"), mappingsYaml);
  }
  return dir;
}

test("old manifests without common-control fields stay valid", () => {
  assert.equal(validateManifestObject(platformManifest()).valid, true);
  assert.equal(validateManifestObject(complianceManifest()).valid, true);
});

test("provides_common_controls is admitted and checked", () => {
  const ok = validateManifestObject(
    platformManifest({
      provides_common_controls: ["IAM-07", "LOG-02"],
      common_controls_version: ">=1.0.0",
    }),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(ok.valid, true, ok.errors.join("; "));
  assert.deepEqual(ok.metadata.provides_common_controls, ["IAM-07", "LOG-02"]);

  // Well-formed but not in the known list: clear error naming the ID.
  const unknown = validateManifestObject(
    platformManifest({ provides_common_controls: ["IAM-99"] }),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(unknown.valid, false);
  assert.match(unknown.errors.join(" "), /'IAM-99' is not a known common control ID/);

  // Without a known list, format is still checked.
  for (const bad of ["iam-07", "IAM07", "IAM-7", "MFA", "IAM-07 ", 7]) {
    const report = validateManifestObject(
      platformManifest({ provides_common_controls: [bad] }),
    );
    assert.equal(report.valid, false, `${String(bad)} should be rejected`);
    assert.match(report.errors.join(" "), /not a valid common control ID/);
  }

  const duplicate = validateManifestObject(
    platformManifest({ provides_common_controls: ["IAM-07", "IAM-07"] }),
  );
  assert.equal(duplicate.valid, false);
  assert.match(duplicate.errors.join(" "), /duplicate common control ID 'IAM-07'/);

  const notAList = validateManifestObject(
    platformManifest({ provides_common_controls: "IAM-07" }),
  );
  assert.equal(notAList.valid, false);
});

test("mapping_file declaration is admitted for compliance packs only", () => {
  const ok = validateManifestObject(
    complianceManifest({
      mapping_file: "mappings.yaml",
      common_controls_version: ">=1.0.0",
    }),
  );
  assert.equal(ok.valid, true, ok.errors.join("; "));
  assert.equal(ok.metadata.mapping_file, "mappings.yaml");

  const platform = validateManifestObject(
    platformManifest({ mapping_file: "mappings.yaml" }),
  );
  assert.equal(platform.valid, false);
  assert.match(platform.errors.join(" "), /only compliance packs/);

  for (const bad of ["../mappings.yaml", "/abs/mappings.yaml", "mappings.txt"]) {
    const report = validateManifestObject(complianceManifest({ mapping_file: bad }));
    assert.equal(report.valid, false, `${bad} should be rejected`);
  }
});

test("plugin directory validates the declared mapping file", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-common-controls-"));
  try {
    // No mapping_file: behaves exactly as before.
    const plain = writeCompliancePack(join(tmp, "plain"), "", null);
    assert.equal(validatePluginDirectory(plain).valid, true);

    const good = writeCompliancePack(
      join(tmp, "good"),
      'mapping_file: "mappings.yaml"\ncommon_controls_version: ">=1.0.0"\n',
      `schema_version: "1.0.0"
mappings:
  - control_id: "VENDOR-001"
    common_control_id: "IAM-07"
    mapping_type: "equivalent"
    confidence: "high"
    review_status: "draft"
`,
    );
    const goodReport = validatePluginDirectory(good, {
      knownCommonControlIds: KNOWN,
    });
    assert.equal(goodReport.valid, true, goodReport.errors.join("; "));
    assert.equal(goodReport.metadata.mapping_count, 1);

    // Declared but missing file.
    const missing = writeCompliancePack(
      join(tmp, "missing"),
      'mapping_file: "mappings.yaml"\n',
      null,
    );
    const missingReport = validatePluginDirectory(missing);
    assert.equal(missingReport.valid, false);
    assert.match(missingReport.errors.join(" "), /does not exist/);

    // Mapping points at a control that is not in the pack.
    const wrongControl = writeCompliancePack(
      join(tmp, "wrong-control"),
      'mapping_file: "mappings.yaml"\n',
      `mappings:
  - control_id: "VENDOR-999"
    common_control_id: "IAM-07"
    mapping_type: "equivalent"
`,
    );
    const wrongReport = validatePluginDirectory(wrongControl);
    assert.equal(wrongReport.valid, false);
    assert.match(wrongReport.errors.join(" "), /'VENDOR-999' is not a control in this pack/);

    // Unknown common control ID in the mapping.
    const unknownId = writeCompliancePack(
      join(tmp, "unknown-id"),
      'mapping_file: "mappings.yaml"\n',
      `mappings:
  - control_id: "VENDOR-001"
    common_control_id: "IAM-99"
    mapping_type: "equivalent"
`,
    );
    const unknownReport = validatePluginDirectory(unknownId, {
      knownCommonControlIds: KNOWN,
    });
    assert.equal(unknownReport.valid, false);
    assert.match(unknownReport.errors.join(" "), /'IAM-99' is not a known common control ID/);

    // Superset without a delta, and related with a delta.
    const superset = writeCompliancePack(
      join(tmp, "superset"),
      'mapping_file: "mappings.yaml"\n',
      `mappings:
  - control_id: "VENDOR-001"
    common_control_id: "IAM-07"
    mapping_type: "superset"
`,
    );
    const supersetReport = validatePluginDirectory(superset);
    assert.equal(supersetReport.valid, false);
    assert.match(supersetReport.errors.join(" "), /'superset' mapping must describe/);

    const related = writeCompliancePack(
      join(tmp, "related"),
      'mapping_file: "mappings.yaml"\n',
      `mappings:
  - control_id: "VENDOR-001"
    common_control_id: "IAM-07"
    mapping_type: "related"
    delta:
      description: "Extra reporting deadline."
`,
    );
    const relatedReport = validatePluginDirectory(related);
    assert.equal(relatedReport.valid, false);
    assert.match(relatedReport.errors.join(" "), /'related' mapping is information only/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("example plugins declare common controls and validate", () => {
  const compliance = validatePluginDirectory(
    join(SDK_ROOT, "examples", "example-compliance-plugin"),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(compliance.valid, true, compliance.errors.join("; "));
  assert.equal(compliance.metadata.mapping_count, 2);

  const platform = validatePluginDirectory(
    join(SDK_ROOT, "examples", "example-python-platform-plugin"),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(platform.valid, true, platform.errors.join("; "));
});

test("marketplace listing admits provides_common_controls, old listings stay valid", () => {
  const listing = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    schema_version: "1.0.0",
    plugin_id: "vendor.plugin",
    name: "Vendor Plugin",
    description: "Collects read-only vendor configuration evidence.",
    plugin_type: "platform",
    license: "MIT",
    repository: "https://github.com/vendor/plugin",
    homepage: null,
    author: { name: "Vendor Security" },
    latest_verified_version: null,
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
        verification: { status: "pending" },
      },
    ],
    ...over,
  });

  assert.equal(validateMarketplaceListing(listing()).valid, true);
  assert.equal(
    validateMarketplaceListing(listing({ provides_common_controls: ["IAM-07"] }), {
      knownCommonControlIds: KNOWN,
    }).valid,
    true,
  );
  const unknown = validateMarketplaceListing(
    listing({ provides_common_controls: ["IAM-99"] }),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(unknown.valid, false);
  assert.match(unknown.errors.join(" "), /'IAM-99' is not a known common control ID/);
  const malformed = validateMarketplaceListing(
    listing({ provides_common_controls: ["mfa"] }),
  );
  assert.equal(malformed.valid, false);
  assert.match(malformed.errors.join(" "), /not a valid common control ID/);
});

test("provides_controls is admitted; unknown declared ID warns, never blocks", () => {
  const report = validateManifestObject(
    platformManifest({
      provides_controls: [
        { id: "mfa", title: "Admin MFA enforced", common_control_id: "IAM-07" },
        { id: "quantum", title: "Quantum key rotation", common_control_id: "QNT-01" },
        { id: "seal", title: "Parcel seal check", category: "physical", keywords: ["tamper seal"] },
      ],
    }),
    { knownCommonControlIds: KNOWN },
  );
  assert.equal(report.valid, true, report.errors.join("; "));
  assert.ok(report.warnings.some((w) => w.includes("QNT-01")), report.warnings.join("; "));
});

test("provides_controls rejects duplicate ids and malformed catalogue IDs", () => {
  const dup = validateManifestObject(
    platformManifest({
      provides_controls: [
        { id: "same", title: "One" },
        { id: "same", title: "Two" },
      ],
    }),
  );
  assert.equal(dup.valid, false);
  assert.ok(dup.errors.some((e) => e.includes("same")), dup.errors.join("; "));

  const bad = validateManifestObject(
    platformManifest({
      provides_controls: [{ id: "x", title: "X", common_control_id: "not-an-id" }],
    }),
  );
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.some((e) => e.includes("not-an-id")), bad.errors.join("; "));
});
