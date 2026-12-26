# Changelog

All notable changes to `sampati-sdk` / `@sampati/sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Changed
- Migrated SDK completely from Python to a **Rust + JavaScript/TypeScript** architecture:
  - `@sampati/sdk` (TypeScript/Node.js package + `sampati-sdk` CLI `init`/`validate`, `packages/js-sdk/`).
  - `sampati-sdk` (Rust crate in `crates/sampati-sdk/`) with frozen v1 schema validators, SHA-256 evidence hashing, secret redaction, async retry/rate-limiter/cursor pagination, and stdio protocol servers.
  - Added frozen `schemas/plugin-protocol.v1.schema.json` defining the isolated JSON-over-stdio subprocess contract (`manifest`, `health_check`, `collect`, `evaluate_check`).
  - Migrated `examples/reference-platform` and `examples/reference-compliance` to TypeScript/JS + YAML over the subprocess protocol.
