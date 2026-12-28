# Sampati Plugin Architecture (v1 — Rust + JavaScript/TypeScript)

Plugins do the work. The Sampati core engine never hard-codes a platform or a law.

- **Platform plugins** (`plugin_type: "platform"`): Talk to one external system using least-privilege read-only credentials and emit normalized `EvidenceRecord` v1 payloads with secrets redacted.
- **Compliance plugins** (`plugin_type: "compliance"`): Encode one law or framework as versioned `ControlDefinition` v1 entries using declarative YAML rules, manual-evidence policy uploads, or subprocess check functions (host OS privileges — no OS sandbox).

## Isolated Subprocess Protocol

Both TypeScript/JavaScript plugins (`@sampati/sdk`) and native Rust plugins (`sampati-sdk` crate) implement the frozen [`plugin-protocol.v1.schema.json`](../schemas/plugin-protocol.v1.schema.json) contract over `stdin`/`stdout` JSON:

- The Rust core engine spawns the plugin command in a clean environment (`env_clear()`), writes a `ProtocolRequest` JSON object to `stdin` (`manifest`, `health_check`, `collect`, or `evaluate_check`), enforces an execution timeout, and validates the `ProtocolResponse` JSON from `stdout`.
- Secrets are passed strictly in the per-invocation `context.secrets` map and never written to disk, logs, or evidence.
