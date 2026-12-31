use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::constants::V1_SCHEMA_VERSION;
use crate::security::redact_secrets;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginType {
    Platform,
    Compliance,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Node,
    Binary,
    Yaml,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldType {
    String,
    Integer,
    Boolean,
    Select,
    Secret,
    Url,
    Textarea,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigField {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub field_type: ConfigFieldType,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
    #[serde(default)]
    pub default: Option<Value>,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub min_value: Option<i64>,
    #[serde(default)]
    pub max_value: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionDecl {
    pub scope: String,
    pub reason: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
}

fn default_true() -> bool {
    true
}

fn default_schema_version() -> String {
    V1_SCHEMA_VERSION.to_string()
}

fn default_sdk_version() -> String {
    ">=0.1.0,<0.2.0".to_string()
}

fn default_author() -> String {
    "Community".to_string()
}

fn default_license() -> String {
    "MIT".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PluginManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub plugin_type: PluginType,
    #[serde(default = "default_sdk_version")]
    pub sdk_version: String,
    pub entrypoint: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub runtime: Option<RuntimeKind>,
    pub description: String,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default = "default_license")]
    pub license: String,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub is_reference_fixture: bool,
    #[serde(default)]
    pub permissions: Vec<PermissionDecl>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub provides_evidence_types: Vec<String>,
    #[serde(default)]
    pub requires_evidence_types: Vec<String>,
    /// Common controls this plugin's evidence can satisfy, by stable ID
    /// (category prefix + number, for example "IAM-07"). Optional: plugins
    /// without it behave exactly as before, and it is left out of the
    /// serialized manifest while empty so older consumers see no change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides_common_controls: Vec<String>,
    /// The plugin's declared control list. Sampati auto-maps each entry
    /// against the common control catalogue on install/sync: exact IDs
    /// map directly, strong text matches become suggested mappings that
    /// never auto-pass on their own, weak matches create no automatic
    /// mapping, and genuinely unique controls are added to the catalogue
    /// with this plugin recorded as their source, so a later plugin
    /// needing the same control reuses it. Optional; omitted while empty
    /// so older consumers see no change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides_controls: Vec<DeclaredPluginControl>,
    /// Compliance packs only: relative path inside the plugin directory to
    /// the file mapping this pack's control_id values to common controls.
    /// Optional: packs without it behave exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_file: Option<String>,
    /// Version range of the common-control definition set this plugin
    /// declares against (for example ">=1.0.0"). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_controls_version: Option<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub framework_version: Option<String>,
    #[serde(default)]
    pub config_schema: Vec<ConfigField>,
}

/// One control a plugin declares in `provides_controls`. `id` is
/// plugin-local; `common_control_id` is the author's exact assertion of
/// which catalogue control this is, when they know it. Declaring an ID
/// that is not in the catalogue yet is allowed: auto-mapping adds the
/// control to the catalogue under that ID with this plugin as source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeclaredPluginControl {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_control_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_types: Vec<String>,
}

/// How a framework control relates to a common control.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MappingType {
    /// Satisfying the common control satisfies the framework control.
    Equivalent,
    /// The framework control asks for less, so a common-control pass also
    /// passes it.
    Subset,
    /// The framework control asks for more; the extra part is described in
    /// `delta` and checked separately.
    Superset,
    /// Linked for information only; never passes anything by itself.
    Related,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MappingDelta {
    /// Plain-language description of the extra requirement.
    pub description: String,
    /// Declarative test for the extra part, same rule language as a
    /// control's rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<Value>,
    /// Manual evidence specification for the extra part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_evidence: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlMapping {
    /// The framework control_id from the pack's controls file.
    pub control_id: String,
    /// Stable common-control ID, for example "IAM-07".
    pub common_control_id: String,
    pub mapping_type: MappingType,
    /// Required for `superset`; not allowed for `related`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<MappingDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Optional pack id, for mapping files covering more than one pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlMappingFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub mappings: Vec<ControlMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Complete,
    Partial,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationStatus {
    Pass,
    Fail,
    Partial,
    Unknown,
}

impl EvaluationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Partial => "partial",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceRecord {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub evidence_type: String,
    pub resource_id: String,
    pub resource_name: String,
    pub source_plugin_id: String,
    #[serde(default = "default_collection_status")]
    pub collection_status: CollectionStatus,
    #[serde(default = "Utc::now")]
    pub collected_at: DateTime<Utc>,
    #[serde(default)]
    pub raw: MapValue,
    #[serde(default)]
    pub normalized: MapValue,
    #[serde(default)]
    pub collection_error: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
}

pub type MapValue = BTreeMap<String, Value>;

fn default_collection_status() -> CollectionStatus {
    CollectionStatus::Complete
}

impl EvidenceRecord {
    pub fn with_computed_hash(mut self) -> Self {
        let hash = compute_evidence_hash(
            &self.evidence_type,
            &self.resource_id,
            &self.source_plugin_id,
            match self.collection_status {
                CollectionStatus::Complete => "complete",
                CollectionStatus::Partial => "partial",
                CollectionStatus::Error => "error",
            },
            &self.raw,
            &self.normalized,
        );
        self.content_hash = Some(hash);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBatch {
    #[serde(default = "default_collection_status")]
    pub status: CollectionStatus,
    #[serde(default)]
    pub records: Vec<EvidenceRecord>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthCheckResult {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub details: MapValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CollectContext {
    pub instance_id: String,
    pub org_id: String,
    pub entity_id: String,
    #[serde(default)]
    pub config: MapValue,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
}

impl CollectContext {
    pub fn sanitize(&self, payload: &Value) -> Value {
        let known: Vec<&str> = self.secrets.values().map(String::as_str).collect();
        redact_secrets(payload, &known)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleClause {
    pub field: String,
    pub op: String,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleEngine {
    Yaml,
    Manual,
    Subprocess,
}

fn default_quantifier() -> String {
    "all".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleSpec {
    pub engine: RuleEngine,
    #[serde(default = "default_quantifier")]
    pub quantifier: String,
    #[serde(default)]
    pub all_of: Vec<RuleClause>,
    #[serde(default)]
    pub any_of: Vec<RuleClause>,
    #[serde(default)]
    pub none_of: Vec<RuleClause>,
    #[serde(default)]
    pub check_function: Option<String>,
    #[serde(default)]
    pub params: MapValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualEvidenceSpec {
    #[serde(default = "default_accepted_types")]
    pub accepted_types: Vec<String>,
    pub guidance: String,
    #[serde(default = "default_review_days")]
    pub review_interval_days: u32,
}

fn default_accepted_types() -> Vec<String> {
    vec![
        "pdf".to_string(),
        "md".to_string(),
        "docx".to_string(),
        "txt".to_string(),
    ]
}

fn default_review_days() -> u32 {
    365
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegalCitation {
    pub source: String,
    pub clause: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<String>,
}

fn default_max_age_hours() -> u32 {
    168
}

fn default_severity() -> Severity {
    Severity::Medium
}

fn default_category() -> String {
    "general".to_string()
}

fn default_owner_role() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlDefinition {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub control_id: String,
    pub framework: String,
    pub framework_version: String,
    pub title: String,
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default = "default_max_age_hours")]
    pub max_evidence_age_hours: u32,
    pub rule: RuleSpec,
    #[serde(default)]
    pub manual_evidence: Option<ManualEvidenceSpec>,
    #[serde(default)]
    pub citations: Vec<LegalCitation>,
    pub remediation: String,
    #[serde(default = "default_owner_role")]
    pub owner_role_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlsFile {
    #[serde(default)]
    pub controls: Vec<ControlDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckContext {
    pub control: ControlDefinition,
    #[serde(default)]
    pub evidence_by_type: HashMap<String, Vec<EvidenceRecord>>,
    #[serde(default)]
    pub params: MapValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckResult {
    pub control_id: String,
    pub resource_id: String,
    pub status: EvaluationStatus,
    pub reason: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub details: MapValue,
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut ordered: serde_json::Map<String, Value> = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                ordered.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(ordered)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn compute_evidence_hash(
    evidence_type: &str,
    resource_id: &str,
    source_plugin_id: &str,
    collection_status: &str,
    raw: &MapValue,
    normalized: &MapValue,
) -> String {
    let payload = serde_json::json!({
        "collection_status": collection_status,
        "evidence_type": evidence_type,
        "normalized": canonicalize_json(&Value::Object(normalized.iter().map(|(k, v)| (k.clone(), v.clone())).collect())),
        "raw": canonicalize_json(&Value::Object(raw.iter().map(|(k, v)| (k.clone(), v.clone())).collect())),
        "resource_id": resource_id,
        "source_plugin_id": source_plugin_id,
    });
    let serialized = serde_json::to_string(&canonicalize_json(&payload)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn load_controls_yaml(path: &Path) -> Result<Vec<ControlDefinition>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read controls file '{}': {e}", path.display()))?;
    let parsed: ControlsFile = serde_yaml_ng::from_str(&text)
        .map_err(|e| format!("Invalid YAML in '{}': {e}", path.display()))?;
    Ok(parsed.controls)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MarketplaceVerificationStatus {
    Pending,
    Verified,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceAuthor {
    pub name: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub contact: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceVerification {
    pub status: MarketplaceVerificationStatus,
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceVersionEntry {
    pub version: String,
    pub commit_sha: String,
    pub archive_url: String,
    pub artifact_sha256: String,
    pub manifest_sha256: String,
    pub sdk_version: String,
    #[serde(default)]
    pub runtime: Option<RuntimeKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_type: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security_fix: bool,
    #[serde(default)]
    pub release_notes: String,
    pub published_at: DateTime<Utc>,
    pub verification: MarketplaceVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MarketplaceListing {
    pub schema_version: String,
    pub plugin_id: String,
    pub name: String,
    pub description: String,
    pub plugin_type: PluginType,
    pub license: String,
    pub repository: String,
    #[serde(default)]
    pub homepage: Option<String>,
    pub author: MarketplaceAuthor,
    pub latest_verified_version: Option<String>,
    #[serde(default)]
    pub permissions: Vec<PermissionDecl>,
    #[serde(default)]
    pub provides_evidence_types: Vec<String>,
    #[serde(default)]
    pub requires_evidence_types: Vec<String>,
    /// Common controls this plugin's evidence can satisfy, by stable ID
    /// (for example "IAM-07"). Optional: listings without it stay valid,
    /// and it is left out while empty so older consumers see no change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides_common_controls: Vec<String>,
    #[serde(default)]
    pub framework: Option<String>,
    #[serde(default)]
    pub framework_version: Option<String>,
    pub versions: Vec<MarketplaceVersionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MarketplaceSecurityPolicy {
    pub requires_maintainer_review: bool,
    pub requires_commit_sha_pin: bool,
    pub requires_sha256_integrity: bool,
    pub update_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MarketplaceRegistry {
    pub schema_version: String,
    pub generated_at: DateTime<Utc>,
    pub security_policy: MarketplaceSecurityPolicy,
    #[serde(default)]
    pub plugins: Vec<MarketplaceListing>,
}
