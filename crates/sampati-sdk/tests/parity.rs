//! Shared JavaScript/Rust parity fixtures: the same
//! tests/fixtures/parity-cases.json the JavaScript suite consumes.

use std::collections::HashSet;
use std::path::PathBuf;

use sampati_sdk::security::{
    classify_host, validate_allowed_host_entry, validate_public_https_url,
    validate_public_https_url_resolved,
};
use sampati_sdk::testing::{
    validate_manifest_value, validate_marketplace_listing_value_with_maintainers,
};
use serde_json::{Value, json};

fn fixture() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/parity-cases.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&raw).expect("parity fixture is valid JSON")
}

fn cases<'a>(fixture: &'a Value, key: &str) -> &'a Vec<Value> {
    fixture[key]
        .as_array()
        .unwrap_or_else(|| panic!("fixture {key} must be an array"))
}

#[test]
fn shared_fixtures_rust_host_classification_table() {
    let fixture = fixture();
    for entry in cases(&fixture, "host_cases") {
        let host = entry["host"].as_str().expect("host");
        assert_eq!(
            classify_host(host).as_str(),
            entry["category"].as_str().expect("category"),
            "{} {host}",
            entry["id"].as_str().expect("id")
        );
    }
}

#[test]
fn shared_fixtures_rust_public_https_url_table() {
    let fixture = fixture();
    for entry in cases(&fixture, "url_cases") {
        let url = entry["url"].as_str().expect("url");
        let problem = validate_public_https_url(url, "archive_url");
        assert_eq!(
            problem.is_none(),
            entry["valid"].as_bool().expect("valid"),
            "{} {url} -> {problem:?}",
            entry["id"].as_str().expect("id")
        );
    }
}

#[test]
fn url_dns_to_private_rejected_rust() {
    let private = validate_public_https_url_resolved(
        "https://api.github.com/plugin.tgz",
        &|_| Ok(vec!["10.0.0.5".to_string()]),
        "archive_url",
    );
    assert!(
        private
            .as_deref()
            .unwrap_or("")
            .contains("resolves to a private address"),
        "{private:?}"
    );
    let ok = validate_public_https_url_resolved(
        "https://api.github.com/plugin.tgz",
        &|_| Ok(vec!["140.82.121.6".to_string()]),
        "archive_url",
    );
    assert_eq!(ok, None);
    let empty = validate_public_https_url_resolved(
        "https://api.github.com/plugin.tgz",
        &|_| Ok(Vec::new()),
        "archive_url",
    );
    assert!(empty.as_deref().unwrap_or("").contains("no addresses"));
}

#[test]
fn shared_fixtures_rust_manifest_cases() {
    let fixture = fixture();
    for entry in cases(&fixture, "manifest_cases") {
        let mut manifest = fixture["base_manifest"].clone();
        for (key, value) in entry["patch"].as_object().expect("patch object") {
            manifest[key] = value.clone();
        }
        let (_, report) = validate_manifest_value(&manifest);
        assert_eq!(
            report.valid,
            entry["valid"].as_bool().expect("valid"),
            "{} errors: {:?}",
            entry["id"].as_str().expect("id"),
            report.errors
        );
        if let Some(needle) = entry["error_contains"].as_str() {
            assert!(
                report.errors.join("; ").to_lowercase().contains(needle),
                "{} expected error containing {needle}, got {:?}",
                entry["id"].as_str().expect("id"),
                report.errors
            );
        }
    }
}

#[test]
fn shared_fixtures_rust_listing_and_verified_reviewer_cases() {
    let fixture = fixture();
    let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
    let future = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    let default_maintainers: HashSet<String> = fixture["maintainers"]
        .as_array()
        .expect("maintainers")
        .iter()
        .filter_map(|value| value.as_str().map(|name| name.to_lowercase()))
        .collect();
    for entry in cases(&fixture, "listing_cases") {
        let mut listing = fixture["base_listing"].clone();
        let patch = entry["patch"].as_object().expect("patch object");
        let mut maintainers = default_maintainers.clone();
        for (key, value) in patch {
            match key.as_str() {
                "author" => {
                    for (author_key, author_value) in value.as_object().expect("author patch") {
                        listing["author"][author_key] = author_value.clone();
                    }
                }
                "version" => {
                    for (version_key, version_value) in value.as_object().expect("version patch") {
                        listing["versions"][0][version_key] = version_value.clone();
                    }
                }
                "maintainers" => {
                    maintainers = value
                        .as_array()
                        .expect("maintainers patch")
                        .iter()
                        .filter_map(|name| name.as_str().map(|name| name.to_lowercase()))
                        .collect();
                }
                _ => {
                    listing[key] = value.clone();
                }
            }
        }
        match listing["versions"][0]["verification"]["reviewed_at"].as_str() {
            Some("PAST") => listing["versions"][0]["verification"]["reviewed_at"] = json!(past),
            Some("FUTURE") => listing["versions"][0]["verification"]["reviewed_at"] = json!(future),
            _ => {}
        }
        let (_, report) =
            validate_marketplace_listing_value_with_maintainers(&listing, &maintainers);
        assert_eq!(
            report.valid,
            entry["valid"].as_bool().expect("valid"),
            "{} errors: {:?}",
            entry["id"].as_str().expect("id"),
            report.errors
        );
        if let Some(needle) = entry["error_contains"].as_str() {
            assert!(
                report.errors.join("; ").to_lowercase().contains(needle),
                "{} expected error containing {needle}, got {:?}",
                entry["id"].as_str().expect("id"),
                report.errors
            );
        }
    }
}

#[test]
fn shared_fixtures_rust_allowed_host_entries() {
    let fixture = fixture();
    for entry in cases(&fixture, "allowed_host_cases") {
        let host = entry["entry"].as_str().expect("entry");
        let problem = validate_allowed_host_entry(host);
        assert_eq!(
            problem.is_ok(),
            entry["valid"].as_bool().expect("valid"),
            "{} {host} -> {problem:?}",
            entry["id"].as_str().expect("id")
        );
    }
}

#[test]
fn protocol_malformed_input_returns_err_rust() {
    let fixture = fixture();
    for entry in cases(&fixture, "protocol_cases") {
        let input = entry["input"].as_str().expect("input");
        let result = sampati_sdk::parse_protocol_request(input);
        assert_eq!(
            result.is_ok(),
            entry["valid"].as_bool().expect("valid"),
            "{} {input:?}",
            entry["id"].as_str().expect("id")
        );
    }
    let oversized = "x".repeat(sampati_sdk::MAX_PROTOCOL_REQUEST_BYTES + 1);
    let err = sampati_sdk::parse_protocol_request(&oversized).expect_err("oversized must fail");
    assert!(err.contains("exceeds"), "{err}");
}
