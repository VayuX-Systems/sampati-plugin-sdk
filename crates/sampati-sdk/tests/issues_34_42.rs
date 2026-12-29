use serde_json::json;

use sampati_sdk::{
    host_matches_allowed, is_private_or_loopback_host, validate_allowed_host_entry,
    validate_manifest_value, validate_marketplace_listing_value,
};

fn manifest(overrides: serde_json::Value) -> serde_json::Value {
    let mut base = json!({
        "schema_version": "1.0.0",
        "id": "vendor.plugin",
        "name": "Vendor Plugin",
        "version": "0.1.0",
        "plugin_type": "platform",
        "entrypoint": "plugin.js",
        "runtime": "node",
        "description": "Vendor collector plugin.",
        "provides_evidence_types": ["vendor.settings"]
    });
    if let (Some(obj), Some(over)) = (base.as_object_mut(), overrides.as_object()) {
        for (k, v) in over {
            obj.insert(k.clone(), v.clone());
        }
    }
    base
}

#[test]
fn allowed_hosts_grammar_and_matcher_parity() {
    assert!(validate_allowed_host_entry("*").is_err());
    assert!(validate_allowed_host_entry("*.com").is_err());
    assert!(validate_allowed_host_entry("*.co.in").is_err());
    assert!(validate_allowed_host_entry("localhost").is_err());
    assert!(validate_allowed_host_entry("https://api.example.com").is_err());
    assert!(validate_allowed_host_entry("api.example.com").is_ok());
    assert!(validate_allowed_host_entry("*.example.com").is_ok());
    assert!(host_matches_allowed(
        "api.example.com",
        &["*.example.com".to_string()]
    ));
    assert!(!host_matches_allowed(
        "a.b.example.com",
        &["*.example.com".to_string()]
    ));
    assert!(!host_matches_allowed(
        "badexample.com",
        &["example.com".to_string()]
    ));
    assert!(is_private_or_loopback_host("127.1"));
    assert!(is_private_or_loopback_host("100.64.0.1"));
    assert!(is_private_or_loopback_host("fd00::1"));
    assert!(!is_private_or_loopback_host("api.example.com"));
}

#[test]
fn manifest_rejects_read_only_false_and_bad_allowed_hosts() {
    let (_, rep) = validate_manifest_value(&manifest(json!({
        "permissions": [{"scope": "metadata:read", "reason": "r", "read_only": false}]
    })));
    assert!(!rep.valid, "{:?}", rep.errors);

    let (_, rep) = validate_manifest_value(&manifest(json!({
        "allowed_hosts": ["*"]
    })));
    assert!(!rep.valid, "{:?}", rep.errors);

    let (_, rep) = validate_manifest_value(&manifest(json!({
        "entrypoint": "../outside.js"
    })));
    assert!(!rep.valid, "{:?}", rep.errors);

    let (_, rep) = validate_manifest_value(&manifest(json!({
        "allowed_hosts": ["api.example.com"]
    })));
    assert!(rep.valid, "{:?}", rep.errors);
}

#[test]
fn verified_requires_named_allowlisted_reviewer_rust() {
    let listing = |reviewer: &str| {
        json!({
            "schema_version": "1.0.0",
            "plugin_id": "vendor.plugin",
            "name": "Vendor Plugin",
            "description": "Collects read-only vendor evidence.",
            "plugin_type": "platform",
            "license": "MIT",
            "repository": "https://github.com/vendor/plugin",
            "author": {"name": "Vendor Security"},
            "latest_verified_version": "0.1.0",
            "provides_evidence_types": ["vendor.settings"],
            "versions": [{
                "version": "0.1.0",
                "commit_sha": "1111111111111111111111111111111111111111",
                "archive_url": "https://github.com/vendor/plugin/releases/download/v0.1.0/plugin.tgz",
                "artifact_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                "manifest_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
                "sdk_version": ">=0.1.0,<0.2.0",
                "update_type": "security_fix",
                "security_fix": true,
                "published_at": "2026-12-28T00:00:00Z",
                "verification": {
                    "status": "verified",
                    "reviewed_by": reviewer,
                    "reviewed_at": "2026-12-28T01:00:00Z",
                    "notes": "Reviewed."
                }
            }]
        })
    };
    let (_, ok) = validate_marketplace_listing_value(&listing("PragneshKumar S. Singh"));
    assert!(ok.valid, "{:?}", ok.errors);
    let (_, generic) = validate_marketplace_listing_value(&listing("maintainer-team"));
    assert!(!generic.valid);
    let (_, random) = validate_marketplace_listing_value(&listing("Random Person"));
    assert!(!random.valid);
    let (_, self_review) = validate_marketplace_listing_value(&listing("Vendor Security"));
    assert!(!self_review.valid);
}
