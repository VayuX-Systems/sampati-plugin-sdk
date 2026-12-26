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

struct MockSdkPlugin;

impl PlatformPlugin for MockSdkPlugin {
    fn manifest(&self) -> PluginManifest {
        let yaml = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/reference-platform/manifest.yaml"),
        )
        .unwrap();
        serde_yaml_ng::from_str(&yaml).unwrap()
    }

    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult> {
        Box::pin(async move {
            let ok = context
                .secrets
                .get("api_token")
                .is_some_and(|t| !t.is_empty());
            Ok(HealthCheckResult {
                ok,
                message: "Mock Rust SDK plugin healthy".to_string(),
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
                evidence_type: "ref.identity_mfa".to_string(),
                resource_id: "user-1".to_string(),
                resource_name: "Admin".to_string(),
                source_plugin_id: "ref.mock_platform".to_string(),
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
async fn test_validate_examples_and_contract_harness() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plat_rep = validate_plugin_directory(&root.join("examples/reference-platform"));
    assert!(plat_rep.valid, "{:?}", plat_rep.errors);
    let comp_rep = validate_plugin_directory(&root.join("examples/reference-compliance"));
    assert!(comp_rep.valid, "{:?}", comp_rep.errors);
    assert_eq!(
        comp_rep
            .metadata
            .get("control_count")
            .and_then(|v| v.as_u64()),
        Some(4)
    );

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
    let report = run_platform_contract_test(&MockSdkPlugin, &ctx).await;
    assert!(report.valid, "{:?}", report.errors);
}
