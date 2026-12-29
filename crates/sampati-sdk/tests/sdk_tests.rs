use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde_json::json;

use sampati_sdk::protocol::BoxFut;
use sampati_sdk::{
    AsyncRateLimiter, CollectContext, CollectionStatus, EvidenceBatch, EvidenceRecord,
    HealthCheckResult, PlatformPlugin, PluginManifest, find_secret_leaks, paginate_cursor,
    redact_secrets, retry_async, run_platform_contract_test, validate_plugin_directory,
};

struct TestSdkPlugin;

impl PlatformPlugin for TestSdkPlugin {
    fn manifest(&self) -> PluginManifest {
        serde_yaml_ng::from_str(
            r#"schema_version: "1.0.0"
id: "unit.rust_platform"
name: "Unit Rust Platform Collector"
version: "0.1.0"
plugin_type: "platform"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "binary"
entrypoint: "plugin.js"
description: "Ephemeral Rust SDK unit test platform collector."
license: "MIT"
provides_evidence_types:
  - "unit.identity_mfa"
"#,
        )
        .unwrap()
    }

    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult> {
        Box::pin(async move {
            let ok = context
                .secrets
                .get("api_token")
                .is_some_and(|t| !t.is_empty());
            Ok(HealthCheckResult {
                ok,
                message: "Rust SDK plugin healthy".to_string(),
                details: BTreeMap::new(),
            })
        })
    }

    fn collect<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, EvidenceBatch> {
        Box::pin(async move {
            let mut raw_map = BTreeMap::new();
            raw_map.insert("token".to_string(), json!("should-be-scrubbed"));
            raw_map.insert("mfa_enabled".to_string(), json!(true));
            let sanitized =
                context.sanitize(&serde_json::Value::Object(raw_map.into_iter().collect()));
            let map: BTreeMap<String, serde_json::Value> = sanitized
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let rec = EvidenceRecord {
                schema_version: "1.0.0".to_string(),
                evidence_type: "unit.identity_mfa".to_string(),
                resource_id: "user-1".to_string(),
                resource_name: "Admin".to_string(),
                source_plugin_id: "unit.rust_platform".to_string(),
                collection_status: CollectionStatus::Complete,
                collected_at: chrono::Utc::now(),
                raw: map.clone(),
                normalized: map,
                collection_error: None,
                content_hash: None,
            }
            .with_computed_hash();
            Ok(EvidenceBatch {
                status: CollectionStatus::Complete,
                records: vec![rec],
                errors: Vec::new(),
            })
        })
    }
}

#[test]
fn test_redact_secrets_and_find_leaks() {
    let payload = json!({
        "user": "alice",
        "api_token": "super-secret-value-1234",
        "nested": {
            "note": "key was AKIAIOSFODNN7EXAMPLE and mysecret9999",
            "password": "hunter2-password"
        },
        "items": [{"authorization": "Bearer abcdefghijklmnopqrstuvwx"}]
    });
    let clean = redact_secrets(&payload, &["mysecret9999"]);
    assert_eq!(clean["api_token"], "[REDACTED]");
    assert_eq!(clean["nested"]["password"], "[REDACTED]");
    assert!(
        !clean["nested"]["note"]
            .as_str()
            .unwrap()
            .contains("AKIAIOSFODNN7EXAMPLE")
    );
    assert!(
        !clean["nested"]["note"]
            .as_str()
            .unwrap()
            .contains("mysecret9999")
    );
    assert_eq!(clean["items"][0]["authorization"], "[REDACTED]");
    assert!(find_secret_leaks(&clean, &["mysecret9999"]).is_empty());

    let leaky = json!({"client_secret": "exposed-val", "ok": "hello"});
    assert_eq!(find_secret_leaks(&leaky, &[]).len(), 1);
}

#[tokio::test]
async fn test_retry_and_pagination_helpers() {
    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_clone = attempts.clone();
    let res = retry_async(
        move || {
            let c = attempts_clone.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 3 { Err("transient") } else { Ok("ok") }
            }
        },
        3,
        Duration::from_millis(1),
        Duration::from_millis(10),
    )
    .await
    .unwrap();
    assert_eq!(res, "ok");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    let limiter = AsyncRateLimiter::new(500.0, 4);
    let items = paginate_cursor(
        |cursor| async move {
            match cursor.as_deref() {
                None => Ok((vec![1, 2], Some("p2".to_string()))),
                Some("p2") => Ok((vec![3], None)),
                _ => Ok((vec![], None)),
            }
        },
        10,
        Some(&limiter),
    )
    .await
    .unwrap();
    assert_eq!(items, vec![1, 2, 3]);

    let loop_err = paginate_cursor(
        |_cursor| async move { Ok((vec![1], Some("same".to_string()))) },
        10,
        None,
    )
    .await
    .unwrap_err();
    assert!(loop_err.to_string().contains("loop"));
}

#[tokio::test]
async fn test_validate_ephemeral_plugins_and_marketplace_schema() {
    let tmp = std::env::temp_dir().join(format!("sampati-sdk-rust-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let comp_dir = tmp.join("comp-pack");
    std::fs::create_dir_all(comp_dir.join("controls")).unwrap();
    std::fs::write(
        comp_dir.join("manifest.yaml"),
        r#"schema_version: "1.0.0"
id: "unit.baseline"
name: "Unit Compliance Pack"
version: "0.1.0"
plugin_type: "compliance"
sdk_version: ">=0.1.0,<0.2.0"
runtime: "yaml"
entrypoint: "controls/rules.yaml"
description: "Ephemeral compliance validation fixture."
framework: "UNIT-BASE"
framework_version: "1.0.0"
requires_evidence_types:
  - "unit.identity_mfa"
"#,
    )
    .unwrap();
    std::fs::write(
        comp_dir.join("controls/rules.yaml"),
        r#"controls:
  - schema_version: "1.0.0"
    control_id: "UNIT-001"
    framework: "UNIT-BASE"
    framework_version: "1.0.0"
    title: "Enforce MFA"
    description: "Check mfa_enabled equals true."
    category: "identity"
    severity: "high"
    requires:
      - "unit.identity_mfa"
    max_evidence_age_hours: 168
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

    let comp_rep = validate_plugin_directory(&comp_dir);
    assert!(comp_rep.valid, "{:?}", comp_rep.errors);
    assert_eq!(
        comp_rep
            .metadata
            .get("control_count")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    let _ = std::fs::remove_dir_all(&tmp);

    let mut secrets = HashMap::new();
    secrets.insert(
        "api_token".to_string(),
        "tok_secret_value_12345".to_string(),
    );
    let ctx = CollectContext {
        instance_id: "inst-1".to_string(),
        org_id: "org-1".to_string(),
        entity_id: "ent-1".to_string(),
        config: BTreeMap::new(),
        secrets,
    };
    let report = run_platform_contract_test(&TestSdkPlugin, &ctx).await;
    assert!(report.valid, "{:?}", report.errors);

    // Marketplace listing requires immutable 40-char commit_sha and SHA-256 checksums
    let valid_listing = json!({
        "schema_version": "1.0.0",
        "plugin_id": "vendor.collector",
        "name": "Vendor Collector",
        "description": "Production vendor integration audited by maintainers.",
        "plugin_type": "platform",
        "license": "MIT",
        "repository": "https://github.com/vendor/collector",
        "homepage": null,
        "author": {"name": "Vendor Org"},
        "latest_verified_version": "1.0.0",
        "permissions": [{"scope": "read_only", "reason": "Inspect settings", "read_only": true}],
        "provides_evidence_types": ["vendor.settings"],
        "versions": [{
            "version": "1.0.0",
            "commit_sha": "0123456789abcdef0123456789abcdef01234567",
            "archive_url": "https://github.com/vendor/collector/releases/download/v1.0.0/pkg.tgz",
            "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "manifest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "sdk_version": ">=0.1.0,<0.2.0",
            "runtime": "node",
            "release_notes": "Initial audited release",
            "published_at": "2026-12-26T00:00:00Z",
            "verification": {
                "status": "verified",
                "reviewed_by": "PragneshKumar S. Singh",
                "reviewed_at": "2026-12-26T01:00:00Z",
                "notes": "Verified"
            }
        }]
    });
    let (_, rep_ok) = sampati_sdk::validate_marketplace_listing_value(&valid_listing);
    assert!(rep_ok.valid, "{:?}", rep_ok.errors);

    let mut invalid_listing = valid_listing.clone();
    invalid_listing["versions"][0]["commit_sha"] = json!("main");
    let (_, rep_bad) = sampati_sdk::validate_marketplace_listing_value(&invalid_listing);
    assert!(!rep_bad.valid);

    let reg_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../marketplace/registry.json");
    let reg_raw = std::fs::read_to_string(&reg_path).unwrap();
    let reg: sampati_sdk::MarketplaceRegistry = serde_json::from_str(&reg_raw).unwrap();
    assert_eq!(reg.schema_version, "1.0.0");
    assert!(reg.security_policy.requires_commit_sha_pin);
    assert!(!reg.plugins.is_empty());
}
