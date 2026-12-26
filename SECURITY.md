# Security Policy (`sampati-plugin-sdk`)

Security issues in `sampati-sdk`, its schema validators, or secret-redaction helpers are treated as release blockers.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.
Email **`contact@vayuxsystems.com`** with subject `[SECURITY] sampati-sdk: <brief summary>` and include reproduction steps and impact. We aim to acknowledge reports within **48 hours**.

## Security Guarantees & Trust Boundary

- **Secret scrubbing:** `CollectContext.sanitize()` and `sampati_sdk.security.redact_secrets()` strip known secret literals and sensitive credential keys (`token`, `secret`, `password`, `api_key`, `private_key`, `authorization`, `cookie`, etc.).
- **Schema enforcement:** `config_schema` validates that `secret` fields never declare default values and manifests declare least-privilege `read_only` permissions.
- **Contract leak checks:** `sampati_sdk.testing` scans emitted evidence and logs for leaked secret literals and high-risk tokens.
- **Plugin execution boundary (Beta):** During Beta, plugins execute in-process inside Sampati CE (`api` and `worker`). Only install VayuX-built or security-reviewed plugin packages until cryptographic plugin signing and container/subprocess isolation ship.
