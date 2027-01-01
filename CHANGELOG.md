# Changelog

All notable changes to `sampati-sdk` / `@sampati/sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Pull requests now target `main` directly and releases are cut by tagging `main`; the long-lived `Development` branch is removed. CI, DCO, CodeQL, Dependency Review, marketplace verification and Dependabot now target `main` only.

## [0.1.4-beta] - 2027-01-01

### Removed
- Python example and scaffold: Python is not supported, `sampati-sdk init python` now fails with a clear error and creates nothing, and the legacy Python example was replaced by a complete TypeScript platform example. Scaffolds for every supported kind now emit a README and passing starter tests, examples are validated and audited in CI, and the funding file was removed until a GitHub Sponsors profile is actually active (verified 2027-01-01: the sponsors page redirects to the organisation, so no sponsorship can flow yet).

### Security
- Validator bypasses closed and JavaScript/Rust parity proven: one shared host classifier per SDK rejects loopback, private, CGNAT, link-local, ULA, multicast, reserved and unspecified addresses in short, integer, hex, octal and IPv4-mapped forms plus internal suffixes and metadata hosts; homepage and author URLs are validated like repository and archive URLs; the listing schema gained its schema id and an asserted email format; shared parity fixtures and a parity matrix cover both SDKs; protocol parsing is size-capped and panic-free on malformed input.

### Changed
- CI, supply-chain and release gates are enforceable: GitHub Actions are SHA-pinned, the Trivy scan fails on CRITICAL/HIGH findings, `Cargo.lock` is committed and CI uses `--locked`, JavaScript lint/typecheck/coverage run in CI, marketplace verification runs on listing/schema/validator pull requests, and a release workflow provides provenance publish with a dry-run default. The Rust crate now packages and builds standalone. Scaffold templates pin the exact current SDK version, and the lockfile version matches the package version.
- Version note: the package version is bumped to `0.1.4-beta` for this release, aligning it with the GitHub pre-release tag. The earlier `v0.1.2-beta` (2026-12-28) and `v0.1.3-beta` (2026-12-29) pre-releases were promotion tags without a package bump, and neither `@sampati/sdk` (npm) nor `sampati-sdk` (crates.io) has been published to a registry yet (verified 2027-01-01).

### Security
- Verified marketplace status now fails closed in the published package: the named-maintainer allowlist is bundled into `dist/`, generic reviewer strings are rejected, and the 8 first-party listings were downgraded to `pending` until a named maintainer re-reviews them.
- Plugin signatures are bound to plugin_id + version + artifact SHA-256 with revocation and clean malformed-input errors; legacy unbound signatures are rejected. Added `sign`/`verify` CLI commands and the signature metadata schema.
- `allowed_hosts` grammar/matcher tightened (no `*`, public-suffix wildcards, private/loopback hosts, or suffix tricks; https-only with redirect re-validation). Scaffolds emit `allowed_hosts: []`.
- Audit scanner now scans by content (JSON/YAML/extensionless and `node_modules`), with raw-network/credential-path/keyring rules, obfuscation normalisation, per-line suppressions with reasons, and honest coverage reporting. Submit packaging re-scans the generated archive and validates `--archive-url`.
- Playground verifies plugin identity/hash, bounds stdin/output, redacts secrets and home paths, and requires `--trust-local-code` for non-interactive runs.
- Validator: `op` is an enum, nested `controls/` are validated and counted, entrypoint pattern + symlink-escape checks, evidence/permission cross-checks, and `read_only:false` is rejected. Schema tightening may reject previously-accepted broken plugins.
- Compatibility is a CE range rule (>=0.1.0 <0.2.0 for SDK 0.1.x) instead of a closed version list; prerelease semver ordering and `security_fix` update type fixed end-to-end.
- CI/DCO/marketplace-verification triggers cover pull requests and pushes to `Development` and `main`; DCO checks every introduced commit.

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
