# Sampati Plugin SDK (`sampati-sdk`)

MIT-licensed public toolkit by [VayuX Systems LLP](https://vayuxsystems.com) for building **platform plugins** and **compliance plugins** for [Sampati Community Edition](https://github.com/VayuX-Systems/sampati) without touching the core engine or dashboard.

> **Stability promise:** Schemas are semantically versioned. Breaking changes to frozen `v1` contracts require an ADR and a major bump (`v2`).

---

## Why MIT?

Sampati uses an intentional open-core split across repositories:

- **`sampati-sdk` (this repo, MIT):** Anyone — including commercial vendors and internal engineering teams — can write, distribute, or keep proprietary plugins built against this SDK without copyleft reaching into plugin packages.
- **[`sampati` / `sampati-ce`](https://github.com/VayuX-Systems/sampati) (`GNU AGPL-3.0`):** Core engine, REST API, ARQ worker, PostgreSQL + RLS schema, and dashboard.

---

## What's Inside

- **Frozen v1 JSON Schemas ([`schemas/`](schemas/)):** Generated deterministically from Pydantic v2 models with zero-drift verification in CI:
  - [`plugin-manifest.v1.schema.json`](schemas/plugin-manifest.v1.schema.json)
  - [`evidence-record.v1.schema.json`](schemas/evidence-record.v1.schema.json)
  - [`control-definition.v1.schema.json`](schemas/control-definition.v1.schema.json)
- **Base Classes ([`src/sampati_sdk/base/`](src/sampati_sdk/base/)):**
  - `PlatformPlugin` — read-only evidence collection (`EvidenceBatch`), health checks, secret scrubbing
  - `CompliancePlugin` — YAML control packs (`load_controls_yaml`), deterministic Python `check_functions()`, optional `law_corpus()`
- **Resilience & Secret Scrubbing ([`resilience.py`](src/sampati_sdk/resilience.py), [`security.py`](src/sampati_sdk/security.py)):**
  - `retry_async` (exponential backoff + bounded jitter), `AsyncRateLimiter` (token bucket), `paginate_cursor` (loop detection)
  - `redact_secrets`, `redact_string`, `find_secret_leaks`
- **Contract Test Harness & Validator ([`src/sampati_sdk/testing/`](src/sampati_sdk/testing/)):**
  - `run_platform_contract_test`, `run_compliance_contract_test`, `validate_plugin_directory`
- **Scaffold & Validation CLI (`sampati-sdk`):**
  - `sampati-sdk init platform <name>`
  - `sampati-sdk init compliance <name>`
  - `sampati-sdk validate <plugin-dir>`
  - `sampati-sdk export-schemas --out schemas [--check]`
- **Reference Fixture Plugins ([`examples/`](examples/)):**
  - `reference-platform` (`ref.mock_platform`) and `reference-compliance` (`ref.baseline`) exist **solely** for contract testing (`is_reference_fixture: true`); they are not production integrations or legal advice.

---

## Quickstart

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -e ".[dev]" -e examples/reference-platform -e examples/reference-compliance

# Verify lint, strict typing, schema drift, and contract tests
.venv/bin/ruff check src tests examples
.venv/bin/ruff format --check src tests examples
.venv/bin/mypy src
.venv/bin/sampati-sdk export-schemas --out schemas --check
.venv/bin/sampati-sdk validate examples/reference-platform
.venv/bin/sampati-sdk validate examples/reference-compliance
.venv/bin/pytest --cov
```

Or run `make check-all` directly.

### Scaffold a New Plugin

```bash
sampati-sdk init platform "My Platform" --out ./my-plugins
sampati-sdk init compliance "My Framework" --out ./my-plugins
sampati-sdk validate ./my-plugins/sampati-plugin-my-platform
sampati-sdk validate ./my-plugins/sampati-plugin-my-framework
```

See [Plugin Architecture](docs/architecture.md) and the complete [Plugin SDK & Lifecycle Guide](docs/plugin-lifecycle.md) (including Hatchling `force-include` packaging for wheels and Docker).

---

## Governance, Licensing & Contributing

- **License:** [MIT](LICENSE) — see also [NOTICE](NOTICE)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Contributor License Agreement (CLA):** [CONTRIBUTOR_LICENSE_AGREEMENT.md](CONTRIBUTOR_LICENSE_AGREEMENT.md) (one-way grant; DCO `git commit -s` required)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security Policy:** [SECURITY.md](SECURITY.md) (report vulnerabilities privately to `contact@vayuxsystems.com`)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
