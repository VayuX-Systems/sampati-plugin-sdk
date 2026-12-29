export const SDK_VERSION = "0.1.1-beta";
export const V1_SCHEMA_VERSION = "1.0.0";
export const PROTOCOL_VERSION = "1.0.0";

export type PluginType = "platform" | "compliance";
export type RuntimeKind = "node" | "binary" | "yaml";
export type CollectionStatus = "complete" | "partial" | "error";
export type EvaluationStatus = "pass" | "fail" | "partial" | "unknown";
export type Severity = "critical" | "high" | "medium" | "low";
export type RuleEngine = "yaml" | "manual" | "subprocess";

export type ConfigFieldType =
  | "string"
  | "integer"
  | "boolean"
  | "select"
  | "secret"
  | "url"
  | "textarea";

export interface ConfigField {
  name: string;
  label: string;
  type: ConfigFieldType;
  description?: string;
  required?: boolean;
  secret?: boolean;
  default?: unknown;
  placeholder?: string | null;
  options?: string[];
  min_value?: number | null;
  max_value?: number | null;
}

export interface PermissionDecl {
  scope: string;
  reason: string;
  read_only?: boolean;
}

export interface PluginManifest {
  schema_version?: string;
  id: string;
  name: string;
  version: string;
  plugin_type: PluginType;
  sdk_version?: string;
  entrypoint: string;
  command?: string[];
  runtime?: RuntimeKind | null;
  description: string;
  author?: string;
  license?: string;
  homepage?: string | null;
  is_reference_fixture?: boolean;
  permissions?: PermissionDecl[];
  allowed_hosts?: string[];
  provides_evidence_types?: string[];
  requires_evidence_types?: string[];
  framework?: string | null;
  framework_version?: string | null;
  config_schema?: ConfigField[];
}

export interface EvidenceRecord {
  schema_version: string;
  evidence_type: string;
  resource_id: string;
  resource_name: string;
  source_plugin_id: string;
  collection_status: CollectionStatus;
  collected_at: string;
  raw: Record<string, unknown>;
  normalized: Record<string, unknown>;
  collection_error?: string | null;
  content_hash?: string | null;
}

export interface EvidenceBatch {
  status: CollectionStatus;
  records: EvidenceRecord[];
  errors?: string[];
}

export interface HealthCheckResult {
  ok: boolean;
  message: string;
  details?: Record<string, unknown>;
}

export interface CollectContext {
  instance_id: string;
  org_id: string;
  entity_id: string;
  config: Record<string, unknown>;
  secrets: Record<string, string>;
  sanitize<T>(payload: T): T;
}

export interface RuleClause {
  field: string;
  op: string;
  value?: unknown;
  description?: string | null;
}

export interface RuleSpec {
  engine: RuleEngine;
  quantifier?: "all" | "any";
  all_of?: RuleClause[];
  any_of?: RuleClause[];
  none_of?: RuleClause[];
  check_function?: string | null;
  params?: Record<string, unknown>;
}

export interface ManualEvidenceSpec {
  accepted_types?: string[];
  guidance: string;
  review_interval_days?: number;
}

export interface LegalCitation {
  source: string;
  clause: string;
  excerpt?: string;
  url?: string | null;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
}

export interface ControlDefinition {
  schema_version?: string;
  control_id: string;
  framework: string;
  framework_version: string;
  title: string;
  description: string;
  category?: string;
  severity?: Severity;
  requires?: string[];
  max_evidence_age_hours?: number;
  rule: RuleSpec;
  manual_evidence?: ManualEvidenceSpec | null;
  citations?: LegalCitation[];
  remediation: string;
  owner_role_hint?: string;
}

export interface CheckContext {
  control: ControlDefinition;
  evidence_by_type: Record<string, EvidenceRecord[]>;
  params: Record<string, unknown>;
}

export interface CheckResult {
  control_id: string;
  resource_id: string;
  status: EvaluationStatus;
  reason: string;
  evidence_ids?: string[];
  details?: Record<string, unknown>;
}

export interface PlatformPlugin {
  manifest(): PluginManifest;
  healthCheck(context: CollectContext): Promise<HealthCheckResult>;
  collect(context: CollectContext): Promise<EvidenceBatch>;
}

export type CheckFunction = (context: CheckContext) => Promise<CheckResult[]> | CheckResult[];

export interface CompliancePlugin {
  manifest(): PluginManifest;
  controls(): ControlDefinition[];
  checkFunctions?(): Record<string, CheckFunction>;
  lawCorpus?(): Array<{ source: string; clause: string; text: string }>;
}

export type MarketplaceVerificationStatus = "pending" | "verified" | "revoked";

export interface MarketplaceAuthor {
  name: string;
  url?: string | null;
  contact?: string | null;
}

export interface MarketplaceVerification {
  status: MarketplaceVerificationStatus;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  notes?: string | null;
}

export interface MarketplaceVersionEntry {
  version: string;
  commit_sha: string;
  archive_url: string;
  artifact_sha256: string;
  manifest_sha256: string;
  sdk_version: string;
  runtime?: RuntimeKind | null;
  update_type?: "feature" | "bug_fix" | "security_fix" | "maintenance";
  security_fix?: boolean;
  release_notes?: string;
  published_at: string;
  verification: MarketplaceVerification;
}

export interface MarketplaceListing {
  schema_version: "1.0.0";
  plugin_id: string;
  name: string;
  description: string;
  plugin_type: PluginType;
  license: string;
  repository: string;
  homepage?: string | null;
  author: MarketplaceAuthor;
  latest_verified_version: string | null;
  permissions?: PermissionDecl[];
  provides_evidence_types?: string[];
  requires_evidence_types?: string[];
  framework?: string | null;
  framework_version?: string | null;
  versions: MarketplaceVersionEntry[];
}

export interface MarketplaceRegistry {
  schema_version: "1.0.0";
  generated_at: string;
  security_policy: {
    requires_maintainer_review: boolean;
    requires_commit_sha_pin: boolean;
    requires_sha256_integrity: boolean;
    update_policy: string;
  };
  plugins: MarketplaceListing[];
}
