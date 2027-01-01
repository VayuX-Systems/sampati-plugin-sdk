#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod constants;
pub mod protocol;
pub mod resilience;
pub mod schemas;
pub mod security;
pub mod testing;

pub use constants::{PROTOCOL_VERSION, SDK_VERSION, V1_SCHEMA_VERSION};
pub use protocol::{
    CompliancePlugin, MAX_PROTOCOL_REQUEST_BYTES, PlatformPlugin, ProtocolMethod, ProtocolRequest,
    ProtocolResponse, parse_protocol_request, serve_compliance_plugin, serve_platform_plugin,
};
pub use resilience::{AsyncRateLimiter, PaginationError, RetryError, paginate_cursor, retry_async};
pub use schemas::{
    CheckContext, CheckResult, CollectContext, CollectionStatus, ConfigField, ConfigFieldType,
    ControlDefinition, ControlMapping, ControlMappingFile, ControlsFile, DeclaredPluginControl,
    EvaluationStatus, EvidenceBatch, EvidenceRecord, HealthCheckResult, LegalCitation,
    ManualEvidenceSpec, MappingDelta, MappingType, MarketplaceAuthor, MarketplaceListing,
    MarketplaceRegistry, MarketplaceSecurityPolicy, MarketplaceVerification,
    MarketplaceVerificationStatus, MarketplaceVersionEntry, PermissionDecl, PluginManifest,
    PluginType, RuleClause, RuleEngine, RuleSpec, RuntimeKind, Severity, compute_evidence_hash,
    load_controls_yaml,
};
pub use security::{
    HostCategory, classify_host, find_secret_leaks, host_matches_allowed,
    is_private_or_loopback_host, normalize_host, redact_secrets, redact_string,
    validate_allowed_host_entry, validate_allowed_hosts, validate_public_https_url,
    validate_public_https_url_resolved,
};
pub use testing::{
    ValidationReport, run_compliance_contract_test, run_platform_contract_test,
    validate_control_value, validate_evidence_value, validate_manifest_value,
    validate_manifest_value_with_known_common_controls, validate_marketplace_listing_value,
    validate_marketplace_listing_value_with_known_common_controls, validate_plugin_directory,
    validate_plugin_directory_with_known_common_controls,
};
