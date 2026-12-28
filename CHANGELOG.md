# Changelog

All notable changes to `sampati-sdk` / `@sampati/sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1-beta] - 2026-12-28

### Added
- **Marketplace:** Added 8 verified official platform plugins (`github.org`, `aws.account`, `microsoft.m365`, `google.workspace`, `zoho.org`, `tally.accounting`, `razorpay.payments`, `msg91.comms`) pinned to `v0.1.0` commit SHAs and SHA-256 checksums.
- **Signing & Provenance (`#13`):** Added Ed25519 artifact signing prototype (`packages/js-sdk/src/signing.ts`) and `docs/plugin-signing-design.md`.
- **Permissions & Sandbox (`#23`):** Added `NetworkSandbox` allowlist enforcement prototype (`packages/js-sdk/src/security.ts`) and `docs/permissions-sandbox-design.md`.
- **Validator Gates (`#15`, `#22`, `#27`):** Enforced non-placeholder descriptions, SPDX license warnings, anti-spoof rejection of self-claimed `verified` publisher flags, and compliance pack legal-review gate.
- **Developer CLI (`#16`, `#17`, `#19`, `#20`, `#24`, `#25`, `#26`):** Added `dev` (hot-reload), `run` (local playground), `mock-evidence`, `check` (CE compatibility matrix), `migrate` (schema migration analyzer & codemods), `updates` (update check + permission diff re-consent), and submission PR check docs.
- **Templates & Guides (`#11`, `#18`, `#21`):** Added `examples/example-python-platform-plugin/` (`sampati-sdk init python`), `examples/example-country-pack/` (`sampati-sdk init country`), `docs/tutorial-first-plugin.md`, `docs/country-pack-guide.md`, `docs/compliance-pack-guide.md`, `docs/verified-publisher-policy.md`, `docs/schema-deprecation-policy.md`, `docs/changelog-format.md`, and `docs/marketplace-pr-checks.md`.

## [0.1.0] - 2026-12-26

### Changed
- Migrated SDK completely from Python to a **Rust + JavaScript/TypeScript** architecture:
  - `@sampati/sdk` (TypeScript/Node.js package + `sampati-sdk` CLI `init`/`validate`, `packages/js-sdk/`).
  - `sampati-sdk` (Rust crate in `crates/sampati-sdk/`) with frozen v1 schema validators, SHA-256 evidence hashing, secret redaction, async retry/rate-limiter/cursor pagination, and stdio protocol servers.
  - Added frozen `schemas/plugin-protocol.v1.schema.json` defining the isolated JSON-over-stdio subprocess contract (`manifest`, `health_check`, `collect`, `evaluate_check`).
  - Added the curated commit-SHA + version + SHA-256 verified Plugin Marketplace (`marketplace/`, `schemas/marketplace-listing.v1.schema.json`, `sampati-sdk marketplace init|validate|build`, and `.github/workflows/marketplace-verify.yml`), removing shipped demo fixture packages in favor of ephemeral in-test contract verification.
