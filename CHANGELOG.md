# Changelog

All notable changes to `sampati-sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added
- Frozen v1 JSON Schemas (`plugin-manifest.v1`, `evidence-record.v1`, `control-definition.v1`) generated deterministically from Pydantic v2 models (`sampati_sdk.schemas`).
- `PlatformPlugin` and `CompliancePlugin` base classes plus `load_controls_yaml` (`sampati_sdk.base`).
- Resilience & security utilities: `retry_async`, `AsyncRateLimiter`, `paginate_cursor` (loop detection), `redact_secrets`, `redact_string`, `find_secret_leaks`.
- Contract test harness (`run_platform_contract_test`, `run_compliance_contract_test`, `validate_plugin_directory`) and fixture helpers.
- `sampati-sdk` CLI (`init platform|compliance`, `validate`, `export-schemas [--check]`) with Hatchling `force-include` packaging.
- Contract-test reference fixture plugins (`examples/reference-platform` and `examples/reference-compliance`).
- Standalone MIT governance, CLA (with DCO enforcement), Dependabot, and GitHub Actions CI.
