use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::{CompliancePlugin, PlatformPlugin};
use crate::schemas::{
    CollectContext, ControlDefinition, EvidenceRecord, MarketplaceListing,
    MarketplaceVerificationStatus, PluginManifest, PluginType, RuleEngine,
};
use crate::security::{
    find_secret_leaks, is_private_or_loopback_host, validate_allowed_host_entry,
};

const MANIFEST_SCHEMA_JSON: &str = include_str!("../../../schemas/plugin-manifest.v1.schema.json");
const EVIDENCE_SCHEMA_JSON: &str = include_str!("../../../schemas/evidence-record.v1.schema.json");
const CONTROL_SCHEMA_JSON: &str =
    include_str!("../../../schemas/control-definition.v1.schema.json");
const MARKETPLACE_LISTING_SCHEMA_JSON: &str =
    include_str!("../../../schemas/marketplace-listing.v1.schema.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub metadata: HashMap<String, Value>,
}

impl ValidationReport {
    pub fn ok(metadata: HashMap<String, Value>) -> Self {
        Self {
            valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
            metadata,
        }
    }
}

fn validate_against_schema(schema_raw: &str, instance: &Value) -> Vec<String> {
    let schema_val: Value = serde_json::from_str(schema_raw).expect("embedded schema valid JSON");
    let validator = jsonschema::validator_for(&schema_val).expect("valid embedded JSON schema");
    validator
        .iter_errors(instance)
        .map(|err| format!("{}: {}", err.instance_path(), err))
        .collect()
}

pub fn validate_manifest_value(value: &Value) -> (Option<PluginManifest>, ValidationReport) {
    let mut errors = validate_against_schema(MANIFEST_SCHEMA_JSON, value);
    let mut parsed: Option<PluginManifest> = None;
    let mut meta = HashMap::new();

    if errors.is_empty() {
        match serde_json::from_value::<PluginManifest>(value.clone()) {
            Ok(manifest) => {
                for field in &manifest.config_schema {
                    if field.secret && field.default.is_some() {
                        errors.push(format!(
                            "Secret config field '{}' must not specify a default value",
                            field.name
                        ));
                    }
                }
                if manifest.plugin_type == PluginType::Compliance && manifest.framework.is_none() {
                    errors.push("Compliance plugin manifest must specify 'framework'".to_string());
                }
                for perm in &manifest.permissions {
                    if !perm.read_only {
                        errors.push(format!(
                            "Permission '{}' declares read_only=false; Sampati v1 plugins are read-only",
                            perm.scope
                        ));
                    }
                    let scope_lower = perm.scope.to_ascii_lowercase();
                    if (scope_lower.starts_with("network")
                        || scope_lower.starts_with("http")
                        || scope_lower.starts_with("egress")
                        || scope_lower.starts_with("outbound"))
                        && manifest.allowed_hosts.is_empty()
                    {
                        errors.push(format!(
                            "Network permission '{}' requires allowed_hosts with specific hostnames",
                            perm.scope
                        ));
                    }
                }
                for entry in &manifest.allowed_hosts {
                    if let Err(e) = validate_allowed_host_entry(entry) {
                        errors.push(e);
                    }
                }
                meta.insert("plugin_id".to_string(), Value::String(manifest.id.clone()));
                meta.insert(
                    "plugin_type".to_string(),
                    serde_json::to_value(&manifest.plugin_type).unwrap(),
                );
                meta.insert(
                    "version".to_string(),
                    Value::String(manifest.version.clone()),
                );
                parsed = Some(manifest);
            }
            Err(e) => errors.push(format!("Manifest deserialization error: {e}")),
        }
    }

    let report = ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings: Vec::new(),
        metadata: meta,
    };
    (parsed, report)
}

pub fn validate_evidence_value(value: &Value) -> (Option<EvidenceRecord>, ValidationReport) {
    let mut errors = validate_against_schema(EVIDENCE_SCHEMA_JSON, value);
    let mut parsed = None;
    if errors.is_empty() {
        match serde_json::from_value::<EvidenceRecord>(value.clone()) {
            Ok(rec) => parsed = Some(rec),
            Err(e) => errors.push(format!("Evidence deserialization error: {e}")),
        }
    }
    let report = ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings: Vec::new(),
        metadata: HashMap::new(),
    };
    (parsed, report)
}

pub fn validate_control_value(value: &Value) -> (Option<ControlDefinition>, ValidationReport) {
    let mut errors = validate_against_schema(CONTROL_SCHEMA_JSON, value);
    let mut parsed = None;
    if errors.is_empty() {
        match serde_json::from_value::<ControlDefinition>(value.clone()) {
            Ok(ctrl) => {
                const ALLOWED_OPS: &[&str] = &[
                    "eq",
                    "neq",
                    "gt",
                    "gte",
                    "lt",
                    "lte",
                    "in",
                    "not_in",
                    "contains",
                    "not_contains",
                    "regex",
                    "exists",
                    "not_exists",
                ];
                for (bucket, clauses) in [
                    ("all_of", &ctrl.rule.all_of),
                    ("any_of", &ctrl.rule.any_of),
                    ("none_of", &ctrl.rule.none_of),
                ] {
                    for (idx, clause) in clauses.iter().enumerate() {
                        if !ALLOWED_OPS.contains(&clause.op.as_str()) {
                            errors.push(format!(
                                "Control '{}' rule.{bucket}[{idx}].op '{}' is unsupported; allowed: {}",
                                ctrl.control_id,
                                clause.op,
                                ALLOWED_OPS.join(", ")
                            ));
                        }
                    }
                }
                if errors.is_empty() {
                    parsed = Some(ctrl);
                }
            }
            Err(e) => errors.push(format!("Control deserialization error: {e}")),
        }
    }
    let report = ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings: Vec::new(),
        metadata: HashMap::new(),
    };
    (parsed, report)
}

pub fn validate_plugin_directory(plugin_dir: &Path) -> ValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut metadata = HashMap::new();

    let manifest_path = plugin_dir.join("manifest.yaml");
    if !manifest_path.is_file() {
        errors.push(format!("Missing manifest.yaml in {}", plugin_dir.display()));
        return ValidationReport {
            valid: false,
            errors,
            warnings,
            metadata,
        };
    }

    let manifest_text = match std::fs::read_to_string(&manifest_path) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("Failed reading manifest.yaml: {e}"));
            return ValidationReport {
                valid: false,
                errors,
                warnings,
                metadata,
            };
        }
    };

    let manifest_val: Value = match serde_yaml_ng::from_str(&manifest_text) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("Invalid YAML in manifest.yaml: {e}"));
            return ValidationReport {
                valid: false,
                errors,
                warnings,
                metadata,
            };
        }
    };

    let (manifest_opt, m_report) = validate_manifest_value(&manifest_val);
    errors.extend(m_report.errors);
    metadata.extend(m_report.metadata);

    if let Some(manifest) = manifest_opt
        && manifest.plugin_type == PluginType::Compliance
    {
        let controls_dir = plugin_dir.join("controls");
        if !controls_dir.is_dir() {
            errors.push("Compliance plugin requires a controls/ directory".to_string());
        } else {
            let mut control_count = 0usize;
            let mut seen_control_ids: HashSet<String> = HashSet::new();
            // Recurse into nested controls/ subdirectories (never silently skip).
            fn collect_control_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for p in paths {
                        if p.is_dir() {
                            collect_control_files(&p, out);
                        } else {
                            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                            if ext == "yaml" || ext == "yml" {
                                out.push(p);
                            }
                        }
                    }
                }
            }
            let mut control_files = Vec::new();
            collect_control_files(&controls_dir, &mut control_files);
            {
                for p in &control_files {
                    let p = p.clone();
                    match std::fs::read_to_string(&p)
                        .ok()
                        .and_then(|t| serde_yaml_ng::from_str::<Value>(&t).ok())
                    {
                        Some(doc) => {
                            if let Some(arr) = doc.get("controls").and_then(Value::as_array) {
                                for item in arr {
                                    let (ctrl_opt, c_rep) = validate_control_value(item);
                                    errors.extend(c_rep.errors);
                                    if let Some(ctrl) = ctrl_opt {
                                        if !seen_control_ids.insert(ctrl.control_id.clone()) {
                                            errors.push(format!(
                                                "Duplicate control_id '{}'",
                                                ctrl.control_id
                                            ));
                                        }
                                        for evidence_type in &ctrl.requires {
                                            if !manifest
                                                .requires_evidence_types
                                                .contains(evidence_type)
                                            {
                                                errors.push(format!(
                                                    "Control '{}' references evidence type '{}' not declared in manifest requires_evidence_types",
                                                    ctrl.control_id, evidence_type
                                                ));
                                            }
                                        }
                                    }
                                    control_count += 1;
                                }
                            } else {
                                errors.push(format!(
                                    "Control file {} missing 'controls' array",
                                    p.display()
                                ));
                            }
                        }
                        None => errors.push(format!("Invalid YAML in {}", p.display())),
                    }
                }
            }
            if control_count == 0 {
                warnings.push("No controls defined in controls/*.yaml".to_string());
            }
            metadata.insert(
                "control_count".to_string(),
                Value::from(control_count as u64),
            );
            metadata.insert(
                "controls_validated".to_string(),
                Value::from(control_count as u64),
            );
        }
    }

    ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings,
        metadata,
    }
}

pub async fn run_platform_contract_test<P: PlatformPlugin>(
    plugin: &P,
    context: &CollectContext,
) -> ValidationReport {
    let mut errors = Vec::new();
    let mut meta = HashMap::new();

    let manifest = plugin.manifest();
    let m_val = serde_json::to_value(&manifest).unwrap();
    let (_, m_rep) = validate_manifest_value(&m_val);
    errors.extend(m_rep.errors);
    meta.extend(m_rep.metadata);

    let health_ok = match plugin.health_check(context).await {
        Ok(res) => {
            meta.insert("health_ok".to_string(), Value::Bool(res.ok));
            res.ok
        }
        Err(e) => {
            errors.push(format!("health_check failed: {e}"));
            false
        }
    };
    let _ = health_ok;

    let known_secrets: Vec<&str> = context.secrets.values().map(String::as_str).collect();
    match plugin.collect(context).await {
        Ok(batch) => {
            meta.insert(
                "record_count".to_string(),
                Value::from(batch.records.len() as u64),
            );
            for rec in &batch.records {
                let rec_val = serde_json::to_value(rec).unwrap();
                let (_, e_rep) = validate_evidence_value(&rec_val);
                errors.extend(e_rep.errors);
                let leaks = find_secret_leaks(&rec_val, &known_secrets);
                for leak in leaks {
                    errors.push(format!(
                        "Secret leak detected in record {}: {leak}",
                        rec.resource_id
                    ));
                }
            }
        }
        Err(e) => errors.push(format!("collect failed: {e}")),
    }

    ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings: Vec::new(),
        metadata: meta,
    }
}

pub fn run_compliance_contract_test<C: CompliancePlugin>(plugin: &C) -> ValidationReport {
    let mut errors = Vec::new();
    let mut meta = HashMap::new();

    let manifest = plugin.manifest();
    let m_val = serde_json::to_value(&manifest).unwrap();
    let (_, m_rep) = validate_manifest_value(&m_val);
    errors.extend(m_rep.errors);
    meta.extend(m_rep.metadata);

    match plugin.controls() {
        Ok(controls) => {
            meta.insert(
                "control_count".to_string(),
                Value::from(controls.len() as u64),
            );
            let mut seen_ids = HashSet::new();
            for ctrl in &controls {
                if !seen_ids.insert(ctrl.control_id.clone()) {
                    errors.push(format!("Duplicate control_id '{}'", ctrl.control_id));
                }
                let c_val = serde_json::to_value(ctrl).unwrap();
                let (_, c_rep) = validate_control_value(&c_val);
                errors.extend(c_rep.errors);
                if ctrl.rule.engine == RuleEngine::Subprocess
                    && ctrl
                        .rule
                        .check_function
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .is_empty()
                {
                    errors.push(format!(
                        "Control '{}' uses subprocess engine without check_function",
                        ctrl.control_id
                    ));
                }
            }
        }
        Err(e) => errors.push(format!("controls() failed: {e}")),
    }

    ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings: Vec::new(),
        metadata: meta,
    }
}

fn is_forbidden_marketplace_url(raw: &str) -> bool {
    let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    else {
        return true;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return true;
    }
    let host_raw = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let h = host_raw.to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h == "example.com"
        || h == "example.org"
        || h == "0.0.0.0"
        || h == "::1"
    {
        return true;
    }
    is_private_or_loopback_host(&h)
}

const DEFAULT_MAINTAINERS_JSON: &str = include_str!("../../../marketplace/maintainers.json");

fn parse_default_maintainers() -> HashSet<String> {
    serde_json::from_str::<Value>(DEFAULT_MAINTAINERS_JSON)
        .ok()
        .and_then(|v| v.get("maintainers").and_then(Value::as_array).cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|item| item.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| {
                    !s.is_empty()
                        && !matches!(
                            s.as_str(),
                            "maintainer-team"
                                | "maintainers"
                                | "vayux systems maintainers"
                                | "team"
                                | "self"
                                | "admin"
                        )
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn validate_marketplace_listing_value(
    value: &Value,
) -> (Option<MarketplaceListing>, ValidationReport) {
    let allowlist = parse_default_maintainers();
    validate_marketplace_listing_value_with_maintainers(value, &allowlist)
}

pub fn validate_marketplace_listing_value_with_maintainers(
    value: &Value,
    maintainers: &HashSet<String>,
) -> (Option<MarketplaceListing>, ValidationReport) {
    let mut errors = validate_against_schema(MARKETPLACE_LISTING_SCHEMA_JSON, value);
    let mut warnings = Vec::new();
    let mut parsed: Option<MarketplaceListing> = None;
    let mut meta = HashMap::new();

    if errors.is_empty() {
        match serde_json::from_value::<MarketplaceListing>(value.clone()) {
            Ok(listing) => {
                let desc_trim = listing.description.trim().to_ascii_lowercase();
                if desc_trim.len() < 20
                    || desc_trim.starts_with("replace with")
                    || desc_trim.starts_with("todo")
                    || desc_trim.starts_with("tbd")
                    || desc_trim.starts_with("example plugin")
                {
                    errors.push(
                        "description must be at least 20 characters and not placeholder text"
                            .to_string(),
                    );
                }
                if is_forbidden_marketplace_url(&listing.repository) {
                    errors.push(
                        "repository must point to a real public HTTPS repository (no userinfo, loopback, or private IPs)".to_string(),
                    );
                }
                const KNOWN_LICENSES: &[&str] = &[
                    "MIT",
                    "Apache-2.0",
                    "BSD-2-Clause",
                    "BSD-3-Clause",
                    "ISC",
                    "MPL-2.0",
                    "LGPL-3.0",
                    "LGPL-3.0-only",
                    "GPL-3.0",
                    "GPL-3.0-only",
                    "AGPL-3.0",
                    "AGPL-3.0-only",
                    "Proprietary",
                ];
                if !KNOWN_LICENSES.contains(&listing.license.as_str()) {
                    warnings.push(format!(
                        "license '{}' is not in the standard SPDX allowlist; verify license compatibility before publishing.",
                        listing.license
                    ));
                }
                if listing.plugin_type == PluginType::Compliance
                    && listing.framework.as_deref().unwrap_or("").trim().is_empty()
                {
                    errors.push(
                        "framework is required for compliance marketplace listings".to_string(),
                    );
                }
                if listing.plugin_type == PluginType::Platform
                    && listing.provides_evidence_types.is_empty()
                {
                    errors.push(
                        "provides_evidence_types is required for platform marketplace listings"
                            .to_string(),
                    );
                }
                let spoof_reviewers = [
                    "self",
                    "author",
                    "me",
                    "owner",
                    "publisher",
                    "admin",
                    "pending",
                    "maintainer-team",
                    "maintainers",
                    "vayux systems maintainers",
                    "team",
                    "tbd",
                    "none",
                    "n/a",
                ];
                let mut seen = HashSet::new();
                let mut verified = HashSet::new();
                for entry in &listing.versions {
                    if !seen.insert(entry.version.clone()) {
                        errors.push(format!("Duplicate version '{}'", entry.version));
                    }
                    if is_forbidden_marketplace_url(&entry.archive_url) {
                        errors.push(format!(
                            "archive_url for '{}' must be a public HTTPS URL without userinfo or private/loopback hosts",
                            entry.version
                        ));
                    }
                    if entry.verification.status == MarketplaceVerificationStatus::Verified {
                        let reviewer = entry
                            .verification
                            .reviewed_by
                            .as_deref()
                            .unwrap_or("")
                            .trim();
                        let reviewer_lower = reviewer.to_ascii_lowercase();
                        if reviewer.is_empty() || entry.verification.reviewed_at.is_none() {
                            errors.push(format!(
                                "Verified version '{}' requires reviewed_by and reviewed_at",
                                entry.version
                            ));
                        } else if entry.verification.reviewed_at.is_some_and(|dt| {
                            dt > chrono::Utc::now() + chrono::Duration::minutes(5)
                        }) {
                            errors.push(format!(
                                "reviewed_at for '{}' cannot be in the future",
                                entry.version
                            ));
                        } else if spoof_reviewers.contains(&reviewer_lower.as_str())
                            || reviewer_lower == listing.author.name.trim().to_ascii_lowercase()
                        {
                            errors.push(format!(
                                "Self-claimed verification ('{reviewer}') is rejected for '{}'",
                                entry.version
                            ));
                        } else if maintainers.is_empty() || !maintainers.contains(&reviewer_lower) {
                            errors.push(format!(
                                "Reviewer '{reviewer}' is not listed in marketplace/maintainers.json for '{}'",
                                entry.version
                            ));
                        } else if listing.plugin_type == PluginType::Compliance
                            && entry
                                .verification
                                .notes
                                .as_deref()
                                .unwrap_or("")
                                .trim()
                                .is_empty()
                        {
                            errors.push(format!(
                                "Verified compliance pack '{}' must document legal-review scope in verification.notes",
                                entry.version
                            ));
                        } else {
                            verified.insert(entry.version.clone());
                        }
                    }
                }
                if let Some(latest) = &listing.latest_verified_version
                    && !verified.contains(latest)
                {
                    errors.push(format!(
                        "latest_verified_version '{latest}' is not an active verified version"
                    ));
                }
                meta.insert(
                    "plugin_id".to_string(),
                    Value::String(listing.plugin_id.clone()),
                );
                meta.insert(
                    "verified_count".to_string(),
                    Value::from(verified.len() as u64),
                );
                parsed = Some(listing);
            }
            Err(e) => errors.push(format!("Marketplace listing deserialization error: {e}")),
        }
    }

    let report = ValidationReport {
        valid: errors.is_empty(),
        errors,
        warnings,
        metadata: meta,
    };
    (parsed, report)
}
