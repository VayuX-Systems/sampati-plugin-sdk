use std::collections::HashSet;
use std::path::{Path, PathBuf};

use sampati_sdk::{
    PluginManifest, validate_manifest_value, validate_manifest_value_with_known_common_controls,
    validate_marketplace_listing_value_with_known_common_controls, validate_plugin_directory,
    validate_plugin_directory_with_known_common_controls,
};
use serde_json::json;

fn known() -> HashSet<String> {
    ["IAM-07", "DAT-01", "LOG-02"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn platform_manifest(extra: serde_json::Value) -> serde_json::Value {
    let mut manifest = json!({
        "schema_version": "1.0.0",
        "id": "vendor.plugin",
        "name": "Vendor Plugin",
        "version": "0.1.0",
        "plugin_type": "platform",
        "sdk_version": ">=0.1.0,<0.2.0",
        "runtime": "node",
        "entrypoint": "plugin.js",
        "description": "Vendor evidence collector plugin.",
        "license": "MIT",
        "provides_evidence_types": ["vendor.settings"]
    });
    manifest
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    manifest
}

#[test]
fn old_manifest_without_common_control_fields_stays_valid_and_unchanged() {
    let (parsed, report) = validate_manifest_value(&platform_manifest(json!({})));
    assert!(report.valid, "{:?}", report.errors);
    let parsed = parsed.expect("manifest parses");
    assert!(parsed.provides_common_controls.is_empty());
    assert!(parsed.mapping_file.is_none());
    // Empty declaration fields are left out of the serialized manifest, so
    // older consumers see exactly the manifest they saw before.
    let serialized = serde_json::to_value(&parsed).unwrap();
    assert!(serialized.get("provides_common_controls").is_none());
    assert!(serialized.get("mapping_file").is_none());
    assert!(serialized.get("common_controls_version").is_none());
}

#[test]
fn provides_common_controls_is_admitted_and_checked() {
    let (parsed, report) = validate_manifest_value_with_known_common_controls(
        &platform_manifest(json!({
            "provides_common_controls": ["IAM-07", "LOG-02"],
            "common_controls_version": ">=1.0.0"
        })),
        Some(&known()),
    );
    assert!(report.valid, "{:?}", report.errors);
    let parsed = parsed.expect("manifest parses");
    assert_eq!(parsed.provides_common_controls, vec!["IAM-07", "LOG-02"]);

    // Well-formed but not in the known list: clear error naming the ID.
    let (_, report) = validate_manifest_value_with_known_common_controls(
        &platform_manifest(json!({ "provides_common_controls": ["IAM-99"] })),
        Some(&known()),
    );
    assert!(!report.valid);
    assert!(
        report
            .errors
            .join(" ")
            .contains("'IAM-99' is not a known common control ID"),
        "{:?}",
        report.errors
    );

    // Without a known list, format is still checked.
    for bad in ["iam-07", "IAM07", "IAM-7", "MFA"] {
        let (_, report) = validate_manifest_value(&platform_manifest(
            json!({ "provides_common_controls": [bad] }),
        ));
        assert!(!report.valid, "{bad} should be rejected");
        assert!(
            report
                .errors
                .join(" ")
                .contains("not a valid common control ID"),
            "{:?}",
            report.errors
        );
    }

    let (_, report) = validate_manifest_value(&platform_manifest(
        json!({ "provides_common_controls": ["IAM-07", "IAM-07"] }),
    ));
    assert!(!report.valid);
    assert!(
        report
            .errors
            .join(" ")
            .contains("duplicate common control ID 'IAM-07'"),
        "{:?}",
        report.errors
    );
}

#[test]
fn mapping_file_is_compliance_only() {
    let (_, report) = validate_manifest_value(&platform_manifest(
        json!({ "mapping_file": "mappings.yaml" }),
    ));
    assert!(!report.valid);
    assert!(
        report.errors.join(" ").contains("only compliance packs"),
        "{:?}",
        report.errors
    );
}

fn write_compliance_pack(dir: &Path, manifest_extra: &str, mappings: Option<&str>) -> PathBuf {
    std::fs::create_dir_all(dir.join("controls")).unwrap();
    std::fs::write(
        dir.join("manifest.yaml"),
        format!(
            r#"schema_version: "1.0.0"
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
{manifest_extra}"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("controls").join("controls.yaml"),
        r#"controls:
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
"#,
    )
    .unwrap();
    if let Some(mappings) = mappings {
        std::fs::write(dir.join("mappings.yaml"), mappings).unwrap();
    }
    dir.to_path_buf()
}

#[test]
fn plugin_directory_validates_declared_mapping_file() {
    let tmp = std::env::temp_dir().join(format!("sampati-common-controls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    // No mapping_file: behaves exactly as before.
    let plain = write_compliance_pack(&tmp.join("plain"), "", None);
    assert!(validate_plugin_directory(&plain).valid);

    let good = write_compliance_pack(
        &tmp.join("good"),
        "mapping_file: \"mappings.yaml\"\ncommon_controls_version: \">=1.0.0\"\n",
        Some(
            "schema_version: \"1.0.0\"\nmappings:\n  - control_id: \"VENDOR-001\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"equivalent\"\n    confidence: \"high\"\n    review_status: \"draft\"\n",
        ),
    );
    let report = validate_plugin_directory_with_known_common_controls(&good, Some(&known()));
    assert!(report.valid, "{:?}", report.errors);
    assert_eq!(report.metadata["mapping_count"], json!(1));

    // Declared but missing file.
    let missing = write_compliance_pack(
        &tmp.join("missing"),
        "mapping_file: \"mappings.yaml\"\n",
        None,
    );
    let report = validate_plugin_directory(&missing);
    assert!(!report.valid);
    assert!(report.errors.join(" ").contains("does not exist"));

    // Mapping points at a control that is not in the pack.
    let wrong = write_compliance_pack(
        &tmp.join("wrong"),
        "mapping_file: \"mappings.yaml\"\n",
        Some(
            "mappings:\n  - control_id: \"VENDOR-999\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"equivalent\"\n",
        ),
    );
    let report = validate_plugin_directory(&wrong);
    assert!(!report.valid);
    assert!(
        report
            .errors
            .join(" ")
            .contains("'VENDOR-999' is not a control in this pack"),
        "{:?}",
        report.errors
    );

    // Superset without a delta.
    let superset = write_compliance_pack(
        &tmp.join("superset"),
        "mapping_file: \"mappings.yaml\"\n",
        Some(
            "mappings:\n  - control_id: \"VENDOR-001\"\n    common_control_id: \"IAM-07\"\n    mapping_type: \"superset\"\n",
        ),
    );
    let report = validate_plugin_directory(&superset);
    assert!(!report.valid);
    assert!(
        report
            .errors
            .join(" ")
            .contains("'superset' mapping must describe"),
        "{:?}",
        report.errors
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn marketplace_listing_admits_provides_common_controls() {
    let listing = |extra: serde_json::Value| {
        let mut listing = json!({
            "schema_version": "1.0.0",
            "plugin_id": "vendor.plugin",
            "name": "Vendor Plugin",
            "description": "Collects read-only vendor configuration evidence.",
            "plugin_type": "platform",
            "license": "MIT",
            "repository": "https://github.com/vendor/plugin",
            "homepage": null,
            "author": { "name": "Vendor Security" },
            "latest_verified_version": null,
            "permissions": [{ "scope": "metadata:read", "reason": "Read metadata", "read_only": true }],
            "provides_evidence_types": ["vendor.settings"],
            "versions": [{
                "version": "0.1.0",
                "commit_sha": "1111111111111111111111111111111111111111",
                "archive_url": "https://github.com/vendor/plugin/releases/download/v0.1.0/plugin.tgz",
                "artifact_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "manifest_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "sdk_version": ">=0.1.0,<0.2.0",
                "published_at": "2026-12-28T00:00:00Z",
                "verification": { "status": "pending" }
            }]
        });
        listing
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        listing
    };

    // Old listing without the field stays valid.
    let (_, report) =
        validate_marketplace_listing_value_with_known_common_controls(&listing(json!({})), None);
    assert!(report.valid, "{:?}", report.errors);

    let (parsed, report) = validate_marketplace_listing_value_with_known_common_controls(
        &listing(json!({ "provides_common_controls": ["IAM-07"] })),
        Some(&known()),
    );
    assert!(report.valid, "{:?}", report.errors);
    assert_eq!(
        parsed.expect("listing parses").provides_common_controls,
        vec!["IAM-07"]
    );

    let (_, report) = validate_marketplace_listing_value_with_known_common_controls(
        &listing(json!({ "provides_common_controls": ["IAM-99"] })),
        Some(&known()),
    );
    assert!(!report.valid);
    assert!(
        report
            .errors
            .join(" ")
            .contains("'IAM-99' is not a known common control ID"),
        "{:?}",
        report.errors
    );
}

#[test]
fn manifest_yaml_with_declaration_parses() {
    let manifest: PluginManifest = serde_yaml_ng::from_str(
        r#"schema_version: "1.0.0"
id: "framework.vendor"
name: "Vendor Framework"
version: "0.1.0"
plugin_type: "compliance"
entrypoint: "controls/controls.yaml"
description: "Vendor compliance pack for testing."
framework: "VENDOR"
mapping_file: "mappings.yaml"
common_controls_version: ">=1.0.0"
"#,
    )
    .unwrap();
    assert_eq!(manifest.mapping_file.as_deref(), Some("mappings.yaml"));
    assert_eq!(manifest.common_controls_version.as_deref(), Some(">=1.0.0"));
}

#[test]
fn provides_controls_is_admitted_and_checked() {
    let (parsed, report) = validate_manifest_value_with_known_common_controls(
        &platform_manifest(json!({
            "provides_controls": [
                {"id": "mfa", "title": "Admin MFA enforced", "common_control_id": "IAM-07"},
                {"id": "seal", "title": "Parcel seal check", "category": "physical",
                 "keywords": ["tamper seal"], "evidence_types": ["vendor.settings"]}
            ]
        })),
        Some(&known()),
    );
    assert!(report.valid, "{:?}", report.errors);
    let parsed = parsed.expect("manifest parses");
    assert_eq!(parsed.provides_controls.len(), 2);
    assert_eq!(
        parsed.provides_controls[0].common_control_id.as_deref(),
        Some("IAM-07")
    );

    // Old manifests serialize without the new field.
    let (parsed, report) = validate_manifest_value(&platform_manifest(json!({})));
    assert!(report.valid, "{:?}", report.errors);
    let serialized = serde_json::to_value(parsed.expect("manifest parses")).unwrap();
    assert!(serialized.get("provides_controls").is_none());
}

#[test]
fn provides_controls_unknown_id_warns_but_does_not_block() {
    // A declared ID the catalogue does not have yet is how a plugin
    // brings a new control: auto-mapping adds it with the plugin as
    // source, so validation must not reject it.
    let (_, report) = validate_manifest_value_with_known_common_controls(
        &platform_manifest(json!({
            "provides_controls": [
                {"id": "quantum", "title": "Quantum key rotation", "common_control_id": "QNT-01"}
            ]
        })),
        Some(&known()),
    );
    assert!(report.valid, "{:?}", report.errors);
    assert!(
        report.warnings.iter().any(|w| w.contains("QNT-01")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn provides_controls_rejects_duplicates_and_bad_ids() {
    let (_, report) = validate_manifest_value(&platform_manifest(json!({
        "provides_controls": [
            {"id": "same", "title": "One"},
            {"id": "same", "title": "Two"}
        ]
    })));
    assert!(!report.valid);
    assert!(
        report.errors.iter().any(|e| e.contains("same")),
        "{:?}",
        report.errors
    );

    let (_, report) = validate_manifest_value(&platform_manifest(json!({
        "provides_controls": [
            {"id": "x", "title": "X", "common_control_id": "not-an-id"}
        ]
    })));
    assert!(!report.valid);
    assert!(
        report.errors.iter().any(|e| e.contains("not-an-id")),
        "{:?}",
        report.errors
    );
}
