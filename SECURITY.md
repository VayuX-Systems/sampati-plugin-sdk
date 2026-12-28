# Security Policy (`sampati-sdk`)

Security issues in `sampati-sdk`, its schema validators, marketplace verification tooling, or secret-redaction helpers are treated as release blockers.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.
Email **`contact@vayuxsystems.com`** with subject `[SECURITY] sampati-sdk: <brief summary>` and include reproduction steps and impact. We aim to acknowledge reports within **48 hours**.

To report a compromised or malicious community plugin listed in `marketplace/registry.json`, email **`contact@vayuxsystems.com`** with subject `[MARKETPLACE-ABUSE] <plugin_id>@<version>` so maintainers can immediately set `verification.status` to `"revoked"`.

## Security Guarantees & Trust Boundary

- **Secret scrubbing:** `@sampati/sdk` (`redactSecrets` / `redactString`) and Rust `sampati_sdk::redact_secrets` strip known secret literals and sensitive credential keys (`token`, `secret`, `password`, `api_key`, `private_key`, `authorization`, `cookie`, etc.).
- **Schema enforcement:** `config_schema` validates that `secret` fields never declare default values and manifests declare least-privilege `read_only` permissions.
- **Contract & static security checks:** `sampati-sdk validate` + `runPlatformContractTest` / `runComplianceContractTest` (and Rust equivalents) check schema conformance and leaked secret literals; `sampati-sdk marketplace audit` scans `.js/.mjs/.cjs/.ts/.rs/.py/.sh` files for `eval`/`new Function`, subprocess spawning, hardcoded webhook URLs, `process.env` reads, `.env*` files, common secret literal patterns, native `.node` addons, and `package.json` lifecycle hooks.
- **Plugin execution & supply-chain boundary:** Platform and subprocess compliance plugins run as OS child processes (`Command::env_clear()`, explicit allowlisted env vars, 30s timeout) inside Sampati CE. **Current boundary:** plugins share the server's OS user privileges (no OS-level UID/filesystem/network sandbox yet), so only install plugins you trust as code. Marketplace listings pin exact SemVer version, 40-char Git `commit_sha`, `artifact_sha256`, and `manifest_sha256`; unverified (`pending`) listings require explicit admin risk confirmation in Sampati CE, and all community plugins are provided **AS IS** with zero warranty or liability.
