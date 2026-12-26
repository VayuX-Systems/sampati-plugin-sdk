# Changelog

All notable changes to `sampati-sdk` / `@sampati/sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Changed
- Migrated SDK completely from Python to a **Rust + JavaScript/TypeScript** architecture:
  - `@sampati/sdk` (TypeScript/Node.js package + `sampati-sdk` CLI `init`/`validate`, `packages/js-sdk/`).
  - `sampati-sdk` (Rust crate in `crates/sampati-sdk/`) with frozen v1 schema validators, SHA-256 evidence hashing, secret redaction, async retry/rate-limiter/cursor pagination, and stdio protocol servers.
  - Added frozen `schemas/plugin-protocol.v1.schema.json` defining the isolated JSON-over-stdio subprocess contract (`manifest`, `health_check`, `collect`, `evaluate_check`).
  - Added the curated commit-SHA + version + SHA-256 verified Plugin Marketplace (`marketplace/`, `schemas/marketplace-listing.v1.schema.json`, `sampati-sdk marketplace init|validate|build`, and `.github/workflows/marketplace-verify.yml`), removing shipped demo fixture packages in favor of ephemeral in-test contract verification.
