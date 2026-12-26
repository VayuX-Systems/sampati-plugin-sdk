# Sampati Plugin Architecture (v1)

Plugins do the work. The Sampati core engine never hard-codes a platform or a law.

- **Platform plugins** (`sampati.platform_plugins`): talk to exactly one external system with least-privilege read-only credentials and emit normalized `EvidenceRecord` v1 payloads with secrets redacted.
- **Compliance plugins** (`sampati.compliance_plugins`): encode exactly one law or framework as versioned `ControlDefinition` v1 entries using declarative YAML rules, deterministic Python check functions, or manual-evidence policy uploads.

Entry-point discovery uses Python `importlib.metadata.entry_points`.
During Beta, plugins run in-process for fast iteration; only reviewed/first-party plugins should be installed until cryptographic signing and container isolation ship.
