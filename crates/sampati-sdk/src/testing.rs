use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::{CompliancePlugin, PlatformPlugin};
use crate::schemas::{
    CollectContext, ControlDefinition, EvidenceRecord, MarketplaceListing,
    MarketplaceVerificationStatus, PluginManifest, PluginType, RuleEngine,
};
use crate::security::{find_secret_leaks, validate_allowed_hosts, validate_public_https_url};

const MANIFEST_SCHEMA_JSON: &str = include_str!("../data/schemas/plugin-manifest.v1.schema.json");
const EVIDENCE_SCHEMA_JSON: &str = include_str!("../data/schemas/evidence-record.v1.schema.json");
const CONTROL_SCHEMA_JSON: &str = include_str!("../data/schemas/control-definition.v1.schema.json");
const MARKETPLACE_LISTING_SCHEMA_JSON: &str =
    include_str!("../data/schemas/marketplace-listing.v1.schema.json");
const CONTROL_MAPPING_SCHEMA_JSON: &str =
    include_str!("../data/schemas/control-mapping.v1.schema.json");

/// Common-control IDs are a category prefix plus a number, for example
/// "IAM-07": 2-4 uppercase letters, a hyphen, then at least two digits.
fn is_valid_common_control_id(id: &str) -> bool {
    let Some((prefix, number)) = id.split_once('-') else {
        return false;
    };
    (2..=4).contains(&prefix.len())
        && prefix.chars().all(|c| c.is_ascii_uppercase())
        && number.len() >= 2
        && number.chars().all(|c| c.is_ascii_digit())
}

/// Check one declared common-control ID for format, and for existence when
/// the caller supplies the registry of known IDs. The definition set lives
/// with the product, not in this SDK, so the SDK does not hardcode the
/// catalogue; without a registry, format and duplicates are still checked.
fn check_common_control_id(
    id: &str,
    field: &str,
    known: Option<&HashSet<String>>,
    errors: &mut Vec<String>,
) {
    if !is_valid_common_control_id(id) {
        errors.push(format!(
            "{field}: '{id}' is not a valid common control ID. Hint: use the category prefix and number from the common-control list, for example 'IAM-07' (uppercase letters, a hyphen, then at least two digits)."
        ));
        return;
    }
    if let Some(known) = known
        && !known.contains(id)
    {
        errors.push(format!(
            "{field}: '{id}' is not a known common control ID. Hint: check the spelling against the common-control list, or update the list this plugin declares against if the control was added recently."
        ));
    }
}

fn check_common_control_id_list(
    value: &Value,
    field: &str,
    known: Option<&HashSet<String>>,
    errors: &mut Vec<String>,
) {
    let Some(ids) = value.get(field) else {
        return;
    };
    let Some(ids) = ids.as_array() else {
        errors.push(format!(
            "{field}: must be a list of common control IDs, for example [\"IAM-07\", \"LOG-02\"]."
        ));
        return;
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for (idx, id) in ids.iter().enumerate() {
        let Some(id) = id.as_str() else {
            errors.push(format!(
                "{field}.{idx}: '{}' is not a valid common control ID. Hint: use the category prefix and number from the common-control list, for example 'IAM-07'.",
                id
            ));
            continue;
        };
        check_common_control_id(id, &format!("{field}.{idx}"), known, errors);
        if !seen.insert(id) {
            errors.push(format!(
                "{field}: duplicate common control ID '{id}'. Hint: list each common control once."
            ));
        }
    }
}

/// Validate `provides_controls`: entry ids unique, id/title present, and
/// any declared `common_control_id` well-formed. An ID that is not in the
/// known list is a warning, not an error — auto-mapping adds new controls
/// to the catalogue with the plugin as source, so the SDK must not block
/// a plugin for bringing a control the catalogue does not have yet.
fn check_provides_controls(
    value: &Value,
    known: Option<&HashSet<String>>,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(entries) = value.get("provides_controls") else {
        return;
    };
    let Some(entries) = entries.as_array() else {
        errors.push(
            "provides_controls: must be a list of declared controls, for example [{\"id\": \"mfa\", \"title\": \"Admin MFA enforced\"}]."
                .to_string(),
        );
        return;
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for (idx, entry) in entries.iter().enumerate() {
        let id = entry.get("id").and_then(Value::as_str).unwrap_or("");
        let title = entry.get("title").and_then(Value::as_str).unwrap_or("");
        if id.trim().is_empty() || title.trim().is_empty() {
            errors.push(format!(
                "provides_controls.{idx}: each declared control needs a non-empty 'id' and 'title'."
            ));
            continue;
        }
        if !seen.insert(id) {
            errors.push(format!(
                "provides_controls: duplicate control id '{id}'. Hint: give each declared control its own id."
            ));
        }
        if let Some(cc_id) = entry.get("common_control_id").filter(|v| !v.is_null()) {
            match cc_id.as_str() {
                Some(cc_id) => {
                    // Format is an error; unknown-to-catalogue is not.
                    let mut format_errors = Vec::new();
                    check_common_control_id(
                        cc_id,
                        &format!("provides_controls.{idx}.common_control_id"),
                        None,
                        &mut format_errors,
                    );
                    errors.extend(format_errors);
                    if let Some(known) = known
                        && !known.contains(cc_id)
                    {
                        warnings.push(format!(
                            "provides_controls.{idx}.common_control_id: '{cc_id}' is not in the known common-control list yet; on install it will be added to the catalogue with this plugin as its source."
                        ));
                    }
                }
                None => errors.push(format!(
                    "provides_controls.{idx}.common_control_id: must be a catalogue ID string like 'IAM-07'."
                )),
            }
        }
    }
}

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

fn is_valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !value.chars().any(|c| c.is_whitespace())
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.split('.').all(|label| !label.is_empty())
}

fn validate_against_schema(schema_raw: &str, instance: &Value) -> Vec<String> {
    // Embedded schemas are compile-time constants covered by the drift
    // test; if one somehow failed to parse, fail closed with an error
    // instead of panicking.
    let schema_val: Value = match serde_json::from_str(schema_raw) {
        Ok(value) => value,
        Err(err) => return vec![format!("embedded schema is invalid JSON: {err}")],
    };
    let validator = match jsonschema::validator_for(&schema_val) {
        Ok(validator) => validator,
        Err(err) => return vec![format!("embedded schema is invalid: {err}")],
    };
    validator
        .iter_errors(instance)
        .map(|err| format!("{}: {}", err.instance_path(), err))
        .collect()
}

pub fn validate_manifest_value(value: &Value) -> (Option<PluginManifest>, ValidationReport) {
    validate_manifest_value_with_known_common_controls(value, None)
}

/// Like [`validate_manifest_value`], but also checks every declared
/// common-control ID against `known_common_control_ids` when a registry is
/// supplied. Declared IDs are always checked for format and duplicates.
pub fn validate_manifest_value_with_known_common_controls(
    value: &Value,
    known_common_control_ids: Option<&HashSet<String>>,
) -> (Option<PluginManifest>, ValidationReport) {
    let mut errors = validate_against_schema(MANIFEST_SCHEMA_JSON, value);
    let mut warnings: Vec<String> = Vec::new();
    check_provides_controls(value, known_common_control_ids, &mut errors, &mut warnings);
    check_common_control_id_list(
        value,
        "provides_common_controls",
        known_common_control_ids,
        &mut errors,
    );
    if let Some(mapping_file) = value.get("mapping_file").filter(|v| !v.is_null()) {
        let mapping_file_str = mapping_file.as_str().unwrap_or("");
        let normalized = mapping_file_str.replace('\\', "/");
        let lower = normalized.to_ascii_lowercase();
        if mapping_file_str.is_empty()
            || normalized.starts_with('/')
            || normalized.contains("://")
            || normalized.split('/').any(|part| part == "..")
            || !(lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json"))
        {
            errors.push(format!(
                "mapping_file: '{mapping_file_str}' must be a relative .yaml, .yml or .json path inside the plugin directory (no leading slash or '..'), for example 'mappings.yaml'."
            ));
        }
        if let Some(plugin_type) = value.get("plugin_type").and_then(Value::as_str)
            && plugin_type != "compliance"
        {
            errors.push(
                "mapping_file: only compliance packs can declare a mapping_file, because it maps the pack's own controls to common controls. Hint: remove 'mapping_file', or declare 'provides_common_controls' if this plugin collects evidence."
                    .to_string(),
            );
        }
    }
    if let Some(version) = value
        .get("common_controls_version")
        .filter(|v| !v.is_null())
        && version.as_str().is_none_or(|v| v.trim().is_empty())
    {
        errors.push(
            "common_controls_version: must be a non-empty version range, for example '>=1.0.0', or be removed."
                .to_string(),
        );
    }
    let mut parsed: Option<PluginManifest> = None;
    let mut meta = HashMap::new();

    // Semantic checks run even when schema validation already failed, so
    // security-relevant rejections (read_only:false, bad allowed_hosts)
    // always carry a clear, specific message, matching the JavaScript SDK.
    {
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
                    let write_words = [
                        "write",
                        "delete",
                        "admin",
                        "full_access",
                        "full-access",
                        "manage",
                        "create",
                        "update",
                        "remove",
                    ];
                    let scope_parts: Vec<&str> =
                        scope_lower.split([':', '.', '_', '/', '-']).collect();
                    if write_words
                        .iter()
                        .any(|word| scope_parts.contains(word) || scope_lower == *word)
                        && !scope_lower.contains("read")
                    {
                        errors.push(format!(
                            "Permission '{}' looks like a write/admin scope; only read-only scopes are allowed",
                            perm.scope
                        ));
                    }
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
                for error in validate_allowed_hosts(&manifest.allowed_hosts) {
                    errors.push(error);
                }
                if let Some(homepage) = &manifest.homepage
                    && validate_public_https_url(homepage, "homepage").is_some()
                {
                    errors.push(
                        "homepage must be a public HTTPS URL without userinfo or private/loopback hosts"
                            .to_string(),
                    );
                }
                for (field, list) in [
                    ("provides_evidence_types", &manifest.provides_evidence_types),
                    ("requires_evidence_types", &manifest.requires_evidence_types),
                ] {
                    let mut seen = HashSet::new();
                    if list.iter().any(|item| !seen.insert(item)) {
                        errors.push(format!("{field}: duplicate evidence types are not allowed"));
                    }
                }
                meta.insert("plugin_id".to_string(), Value::String(manifest.id.clone()));
                meta.insert(
                    "plugin_type".to_string(),
                    serde_json::to_value(&manifest.plugin_type).unwrap_or(Value::Null),
                );
                meta.insert(
                    "version".to_string(),
                    Value::String(manifest.version.clone()),
                );
                if !manifest.provides_common_controls.is_empty() {
                    meta.insert(
                        "provides_common_controls".to_string(),
                        serde_json::to_value(&manifest.provides_common_controls)
                            .unwrap_or(Value::Null),
                    );
                }
                if let Some(mapping_file) = &manifest.mapping_file {
                    meta.insert(
                        "mapping_file".to_string(),
                        Value::String(mapping_file.clone()),
                    );
                }
                if !manifest.provides_controls.is_empty() {
                    meta.insert(
                        "provides_controls".to_string(),
                        serde_json::to_value(&manifest.provides_controls).unwrap_or(Value::Null),
                    );
                }
                parsed = Some(manifest);
            }
            Err(e) => {
                if errors.is_empty() {
                    errors.push(format!("Manifest deserialization error: {e}"));
                }
            }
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
    validate_plugin_directory_with_known_common_controls(plugin_dir, None)
}

/// Like [`validate_plugin_directory`], but also checks every declared
/// common-control ID (in the manifest and in a declared mapping file)
/// against `known_common_control_ids` when a registry is supplied.
pub fn validate_plugin_directory_with_known_common_controls(
    plugin_dir: &Path,
    known_common_control_ids: Option<&HashSet<String>>,
) -> ValidationReport {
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

    let (manifest_opt, m_report) =
        validate_manifest_value_with_known_common_controls(&manifest_val, known_common_control_ids);
    errors.extend(m_report.errors);
    metadata.extend(m_report.metadata);

    let mut seen_control_ids: HashSet<String> = HashSet::new();
    if let Some(manifest) = &manifest_opt
        && manifest.plugin_type == PluginType::Compliance
    {
        let controls_dir = plugin_dir.join("controls");
        if !controls_dir.is_dir() {
            errors.push("Compliance plugin requires a controls/ directory".to_string());
        } else {
            let mut control_count = 0usize;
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
                    match std::fs::read_to_string(p)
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

    // A declared mapping_file must exist inside the plugin directory and
    // every entry must point at a real control in this pack and a valid
    // common control. Packs without a mapping_file skip this entirely and
    // behave exactly as before.
    if let Some(manifest) = &manifest_opt
        && manifest.plugin_type == PluginType::Compliance
        && let Some(mapping_file) = &manifest.mapping_file
        && !mapping_file.trim().is_empty()
    {
        let mapping_rel = mapping_file.replace('\\', "/");
        let mapping_path = plugin_dir.join(&mapping_rel);
        if !mapping_path.is_file() {
            errors.push(format!(
                "mapping_file: '{mapping_file}' does not exist inside {}. Hint: add the mapping file, or remove 'mapping_file' from manifest.yaml.",
                plugin_dir.display()
            ));
        } else {
            let inside = match (
                std::fs::canonicalize(plugin_dir),
                std::fs::canonicalize(&mapping_path),
            ) {
                (Ok(root), Ok(real)) => real.starts_with(&root),
                _ => false,
            };
            if !inside {
                errors.push(format!(
                    "mapping_file: '{mapping_rel}' resolves outside the plugin directory (symlink escape)."
                ));
            } else {
                let is_json = mapping_rel.to_ascii_lowercase().ends_with(".json");
                let parsed = std::fs::read_to_string(&mapping_path)
                    .map_err(|e| e.to_string())
                    .and_then(|text| {
                        if is_json {
                            serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())
                        } else {
                            serde_yaml_ng::from_str::<Value>(&text).map_err(|e| e.to_string())
                        }
                    });
                match parsed {
                    Err(e) => errors.push(format!("Invalid mapping file {mapping_rel}: {e}")),
                    Ok(doc) => {
                        errors.extend(validate_against_schema(CONTROL_MAPPING_SCHEMA_JSON, &doc));
                        match doc.get("mappings").and_then(Value::as_array) {
                            None => errors.push(format!(
                                "{mapping_rel} [mappings]: expected a 'mappings' list. Hint: wrap mapping entries under a top-level 'mappings:' key."
                            )),
                            Some(mappings) => {
                                let mut seen_pairs: HashSet<String> = HashSet::new();
                                for (idx, entry) in mappings.iter().enumerate() {
                                    let control_id =
                                        entry.get("control_id").and_then(Value::as_str).unwrap_or("");
                                    if !control_id.trim().is_empty()
                                        && !seen_control_ids.is_empty()
                                        && !seen_control_ids.contains(control_id.trim())
                                    {
                                        errors.push(format!(
                                            "{mapping_rel} [mappings[{idx}].control_id]: '{control_id}' is not a control in this pack. Hint: use a control_id from the controls files, or remove this mapping."
                                        ));
                                    }
                                    let common_control_id = entry
                                        .get("common_control_id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("");
                                    check_common_control_id(
                                        common_control_id,
                                        &format!("{mapping_rel} [mappings[{idx}].common_control_id]"),
                                        known_common_control_ids,
                                        &mut errors,
                                    );
                                    let pair = format!("{control_id} -> {common_control_id}");
                                    if !seen_pairs.insert(pair.clone()) {
                                        errors.push(format!(
                                            "{mapping_rel} [mappings[{idx}]]: duplicate mapping '{pair}'. Hint: keep one entry per control and common control pair."
                                        ));
                                    }
                                    let mapping_type =
                                        entry.get("mapping_type").and_then(Value::as_str).unwrap_or("");
                                    let has_delta =
                                        entry.get("delta").is_some_and(|d| !d.is_null());
                                    if mapping_type == "superset" && !has_delta {
                                        errors.push(format!(
                                            "{mapping_rel} [mappings[{idx}].delta]: a 'superset' mapping must describe the extra part this framework asks for beyond the common control. Hint: add 'delta' with a plain-language 'description', or change 'mapping_type' if there is no extra part."
                                        ));
                                    }
                                    if mapping_type == "related" && has_delta {
                                        errors.push(format!(
                                            "{mapping_rel} [mappings[{idx}].delta]: a 'related' mapping is information only and must not carry a 'delta'. Hint: remove 'delta', or use 'superset' if the extra part must be checked."
                                        ));
                                    }
                                }
                                metadata.insert(
                                    "mapping_count".to_string(),
                                    Value::from(mappings.len() as u64),
                                );
                            }
                        }
                    }
                }
            }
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
    let m_val = serde_json::to_value(&manifest).unwrap_or(Value::Null);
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
                let rec_val = serde_json::to_value(rec).unwrap_or(Value::Null);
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
    let m_val = serde_json::to_value(&manifest).unwrap_or(Value::Null);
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
                let c_val = serde_json::to_value(ctrl).unwrap_or(Value::Null);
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

const DEFAULT_MAINTAINERS_JSON: &str = include_str!("../data/marketplace/maintainers.json");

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

/// Like [`validate_marketplace_listing_value`], but also checks every
/// declared common-control ID against `known_common_control_ids` when a
/// registry is supplied.
pub fn validate_marketplace_listing_value_with_known_common_controls(
    value: &Value,
    known_common_control_ids: Option<&HashSet<String>>,
) -> (Option<MarketplaceListing>, ValidationReport) {
    let allowlist = parse_default_maintainers();
    validate_marketplace_listing_internal(value, &allowlist, known_common_control_ids)
}

pub fn validate_marketplace_listing_value_with_maintainers(
    value: &Value,
    maintainers: &HashSet<String>,
) -> (Option<MarketplaceListing>, ValidationReport) {
    validate_marketplace_listing_internal(value, maintainers, None)
}

fn validate_marketplace_listing_internal(
    value: &Value,
    maintainers: &HashSet<String>,
    known_common_control_ids: Option<&HashSet<String>>,
) -> (Option<MarketplaceListing>, ValidationReport) {
    let mut errors = validate_against_schema(MARKETPLACE_LISTING_SCHEMA_JSON, value);
    check_common_control_id_list(
        value,
        "provides_common_controls",
        known_common_control_ids,
        &mut errors,
    );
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
                if let Some(homepage) = &listing.homepage
                    && validate_public_https_url(homepage, "homepage").is_some()
                {
                    errors.push(
                        "homepage must be a public HTTPS URL without userinfo or private/loopback hosts"
                            .to_string(),
                    );
                }
                if let Some(author_url) = &listing.author.url
                    && validate_public_https_url(author_url, "author.url").is_some()
                {
                    errors.push(
                        "author.url must be a public HTTPS URL without userinfo or private/loopback hosts"
                            .to_string(),
                    );
                }
                if let Some(contact) = &listing.author.contact
                    && !is_valid_email(contact)
                {
                    errors.push(format!(
                        "author.contact '{contact}' is not a valid email address"
                    ));
                }
                if validate_public_https_url(&listing.repository, "repository").is_some() {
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
                    if validate_public_https_url(&entry.archive_url, "archive_url").is_some() {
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
                                "Verified compliance pack '{}' must document scope and citations in verification.notes",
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
