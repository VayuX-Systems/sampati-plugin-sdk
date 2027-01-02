<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/brand/logo-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./docs/brand/logo-lockup-light.svg">
    <img src="./docs/brand/logo-lockup-light.svg" alt="Sampati — Compliance, Proven" width="340">
  </picture>
</p>

# Sampati Plugin SDK (`sampati-sdk` / `@sampati/sdk`)

[![CI](https://github.com/VayuX-Systems/sampati-plugin-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/VayuX-Systems/sampati-plugin-sdk/actions/workflows/ci.yml)
[![Marketplace Verification](https://github.com/VayuX-Systems/sampati-plugin-sdk/actions/workflows/marketplace-verify.yml/badge.svg?branch=main)](https://github.com/VayuX-Systems/sampati-plugin-sdk/actions/workflows/marketplace-verify.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-SDK-3178C6?logo=typescript&logoColor=white)](packages/js-sdk/)
[![Rust](https://img.shields.io/badge/Rust-SDK-000000?logo=rust&logoColor=white)](crates/sampati-sdk/)
[![GitHub stars](https://img.shields.io/github/stars/VayuX-Systems/sampati-plugin-sdk?style=social)](https://github.com/VayuX-Systems/sampati-plugin-sdk/stargazers)
[![GitHub forks](https://img.shields.io/github/forks/VayuX-Systems/sampati-plugin-sdk?style=social)](https://github.com/VayuX-Systems/sampati-plugin-sdk/network/members)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

MIT-licensed **Rust + JavaScript/TypeScript** toolkit by [VayuX Systems LLP](https://vayuxsystems.com) for building **platform plugins** and **compliance plugins** for [Sampati Community Edition](https://github.com/VayuX-Systems/Sampati-CE) without touching the core engine or dashboard.

> **Stability promise:** Frozen `v1` schemas and the stdio JSON subprocess protocol are semantically versioned. Breaking changes require an ADR and a major bump (`v2`).

## Supported languages

- **TypeScript / JavaScript** — the `@sampati/sdk` package and `sampati-sdk` CLI in [`packages/js-sdk/`](packages/js-sdk/) (Node.js >= 22). This is the recommended way to build a platform plugin.
- **Rust** — the `sampati-sdk` crate in [`crates/sampati-sdk/`](crates/sampati-sdk/).
- **YAML** — compliance packs and country packs are authored as YAML (controls, mappings and locales), validated against the frozen v1 schemas in [`schemas/`](schemas/).

**Python is not supported.** There is no Python SDK, new plugins must not be built in Python, and `sampati-sdk init python` is rejected with a clear error. Supported scaffolds are `platform` (TypeScript), `compliance` (YAML) and `country` (YAML).

---

## Why Rust + JavaScript/TypeScript & Subprocess Protocol?

- **Community-friendly authoring (`@sampati/sdk` in JS/TS & `sampati-sdk` in Rust):** Cloud and SaaS SDKs (AWS, GitHub, Google Workspace, Zoho) are first-class in Node.js/TypeScript and Rust, while compliance rules stay human-readable YAML.
- **Subprocess protocol boundary:** Plugins execute as child processes with scrubbed env (`env_clear()`) communicating over the frozen [`plugin-protocol.v1.schema.json`](schemas/plugin-protocol.v1.schema.json) stdin/stdout JSON contract. Note: Sampati CE does **not** enforce an OS-level sandbox yet — plugins run with the host backend's OS user privileges, so install only trusted/reviewed code.
- **MIT License:** Anyone — including commercial vendors and internal engineering teams — can write, distribute, or keep proprietary plugins built on this SDK without copyleft reaching into plugin packages.

---

## What's Inside

- **Frozen v1 JSON Schemas ([`schemas/`](schemas/)):**
  - [`plugin-manifest.v1.schema.json`](schemas/plugin-manifest.v1.schema.json)
  - [`evidence-record.v1.schema.json`](schemas/evidence-record.v1.schema.json)
  - [`control-definition.v1.schema.json`](schemas/control-definition.v1.schema.json)
  - [`plugin-protocol.v1.schema.json`](schemas/plugin-protocol.v1.schema.json)
  - [`marketplace-listing.v1.schema.json`](schemas/marketplace-listing.v1.schema.json)
- **TypeScript / JavaScript SDK & CLI ([`packages/js-sdk/`](packages/js-sdk/)):**
  - `PlatformPlugin` & `CompliancePlugin` interfaces + `servePlatformPlugin` / `serveCompliancePlugin`
  - `redactSecrets`, `redactString`, `findSecretLeaks`, `computeEvidenceHash`, `buildEvidenceRecord`
  - `retryAsync`, `AsyncRateLimiter`, `paginateCursor` (loop detection)
  - Contract test harness (`runPlatformContractTest`, `runComplianceContractTest`, `validatePluginDirectory`, `validateMarketplaceDirectory`)
  - CLI (`sampati-sdk init`, `validate`, `check`, `run`, `dev`, `mock-evidence`, `migrate`, `updates`, `sign`, `verify`, `marketplace` — see [CLI Commands](#cli-commands))
- **Rust SDK Crate ([`crates/sampati-sdk/`](crates/sampati-sdk/)):**
  - Native Rust schemas, secret redaction, async retry/rate-limiter/pagination, stdio server helpers (`serve_platform_plugin`, `serve_compliance_plugin`), and contract test harness
- **55+ verified plugins ([Sampati-Plugins](https://github.com/Sampati-Plugins)):**
  - **55+ verified plugins** — the official plugins maintained in the [Sampati-Plugins](https://github.com/Sampati-Plugins) organisation. Plugins published outside that organisation are unverified until maintainer review. "Verified" means official and maintained by VayuX Systems; it does not mean every plugin has been tested against a live vendor account. Build yours with this SDK and submit it to the marketplace below; it stays unverified until maintainer review.
- **Community Plugin Marketplace ([`marketplace/`](marketplace/)):**
  - Curated directory (`marketplace/registry.json`) for discovering verified and community-submitted plugins directly inside Sampati CE.
  - Every release pins an exact SemVer `version`, immutable 40-char Git `commit_sha`, and SHA-256 digests (`artifact_sha256` & `manifest_sha256`). Unverified submissions appear with clear warnings until maintainer review; updates require a quick PR bumping version + commit SHA + checksums (`sampati-sdk marketplace submit`) — see [`marketplace/PUBLISHING.md`](marketplace/PUBLISHING.md).

---

## Quickstart

**Prerequisites:** Node.js **≥ 22** (for JS/TS SDK & tests) and stable Rust (for `sampati-sdk` crate).

```bash
# Install npm workspace & build JS/TS SDK + validate Marketplace
npm install
npm run build
npm test
npm run validate

# Run Rust SDK tests & clippy lints
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
```

Or run `make check-all`.

### CLI Commands

Run `sampati-sdk <command> --help`, `sampati-sdk help <command>`, or `sampati-sdk marketplace <subcommand> --help` for flags, defaults, exit codes, and examples. Before running `run` or `dev` on a scaffolded TypeScript plugin, build it first (`npm install && npm run build` inside the plugin directory) so `dist/plugin.js` exists.

| Command | Purpose | Example |
|---|---|---|
| `init` | Scaffold a new plugin or country compliance pack | `node packages/js-sdk/dist/cli.js init platform "My Platform" --out ./my-plugins` |
| `validate` | Validate `manifest.yaml` and `controls/*.yaml` against frozen v1 schemas | `node packages/js-sdk/dist/cli.js validate ./my-plugins/sampati-plugin-my-platform` |
| `check` | Check plugin compatibility against target CE / SDK versions | `node packages/js-sdk/dist/cli.js check ./my-plugins/sampati-plugin-my-platform --ce-version 0.1.1-beta` |
| `run` | Run a built plugin once in a scrubbed local playground | `node packages/js-sdk/dist/cli.js run ./my-plugins/sampati-plugin-my-platform --method manifest --trust-local-code` |
| `dev` | Watch a built plugin directory and reload/validate on changes | `node packages/js-sdk/dist/cli.js dev ./my-plugins/sampati-plugin-my-platform --method manifest --once` |
| `mock-evidence` | Generate deterministic schema-valid evidence fixtures | `node packages/js-sdk/dist/cli.js mock-evidence identity_config --count 2` |
| `migrate` | Analyze required changes for a target schema version | `node packages/js-sdk/dist/cli.js migrate ./my-plugins/sampati-plugin-my-platform --to 1.0.0` |
| `updates` | Check installed plugins for verified updates and permission diffs | `node packages/js-sdk/dist/cli.js updates marketplace/registry.json --installed custom.demo@0.1.0` |
| `sign` | Generate keys or sign an archive bound to plugin_id, version, and SHA-256 | `node packages/js-sdk/dist/cli.js sign --generate-keypair --out-prefix ./tmp-key` |
| `verify` | Verify a plugin signature against exact plugin_id, version, and archive | `node packages/js-sdk/dist/cli.js verify plugin.tgz --signature signature.json --public-key-file ./tmp-key.public.pem --plugin-id custom.my_platform --version 0.1.0` |
| `marketplace` | Scaffold, audit, submit, validate, and index marketplace listings | `node packages/js-sdk/dist/cli.js marketplace validate marketplace --strict` |

Sign and verify example (creates keys, archive, and signature before verifying):

```bash
node packages/js-sdk/dist/cli.js sign --generate-keypair --out-prefix ./tmp-key
tar -czf plugin.tgz -C ./my-plugins sampati-plugin-my-platform
node packages/js-sdk/dist/cli.js sign plugin.tgz --plugin-id custom.my_platform --version 0.1.0 --publisher my-publisher --private-key-file ./tmp-key.private.pem --public-key-file ./tmp-key.public.pem --out signature.json
node packages/js-sdk/dist/cli.js verify plugin.tgz --signature signature.json --public-key-file ./tmp-key.public.pem --plugin-id custom.my_platform --version 0.1.0
```

### Scaffold a New Plugin

```bash
node packages/js-sdk/dist/cli.js init platform "My Platform" --out ./my-plugins
node packages/js-sdk/dist/cli.js init compliance "My Framework" --out ./my-plugins
node packages/js-sdk/dist/cli.js validate ./my-plugins/sampati-plugin-my-platform
node packages/js-sdk/dist/cli.js validate ./my-plugins/sampati-plugin-my-framework
```

See [Plugin Architecture](docs/architecture.md), the [Plugin SDK & Lifecycle Guide](docs/plugin-lifecycle.md), and the [30-Minute First Plugin Tutorial](docs/tutorial-first-plugin.md).

### Examples

Every example below is validated and audited in CI, and its tests run there too.

| Example | Language | What it demonstrates |
| --- | --- | --- |
| [example-typescript-platform-plugin](examples/example-typescript-platform-plugin/) | TypeScript | Platform plugin with declared permissions and allowed hosts, evidence through SDK APIs only, and common-control declarations |
| [example-compliance-plugin](examples/example-compliance-plugin/) | YAML | Compliance pack with declarative controls, a mapping file and declared controls |
| [example-country-pack](examples/example-country-pack/) | YAML | Country pack with controls, locale metadata and jurisdiction notices |

### Guides & Design Docs

- [Build Your First Plugin (30-min tutorial)](docs/tutorial-first-plugin.md)
- [Country Pack Authoring Guide](docs/country-pack-guide.md) & [example-country-pack](examples/example-country-pack/)
- [Compliance Pack Guide](docs/compliance-pack-guide.md)
- [Plugin Signing & Provenance Design](docs/plugin-signing-design.md)
- [Permissions Manifest & Sandbox Design](docs/permissions-sandbox-design.md)
- [Verified Publisher Identity Policy](docs/verified-publisher-policy.md)
- [Schema Deprecation & Migration Policy](docs/schema-deprecation-policy.md)
- [Changelog Format & Update Checks](docs/changelog-format.md)
- [Marketplace Submission & PR Checks](docs/marketplace-pr-checks.md)

---

## Compatibility

Release coupling: during the 0.x beta line, **SDK 0.1.x supports Sampati CE
>=0.1.0 <0.2.0**. Compatibility is a range rule, not a closed list: a future
CE release inside the range works without an SDK update; outside the range
`check` fails and names the supported range. Maintainers update this table
at every CE release.

| SDK version | Supported CE range | Notes |
| --- | --- | --- |
| 0.1.x (incl. 0.1.4-beta) | >=0.1.0 <0.2.0 | Beta line; schema v1 frozen |

## Security model notes

- **Verified marketplace listings** require a named reviewer from
  `marketplace/maintainers.json` (bundled into the published package;
  validation fails closed if the allowlist cannot be loaded). Generic
  reviewer strings never verify a listing, and a maintainer may not be the
  sole verifier of their own listing. See
  [docs/verified-publisher-policy.md](docs/verified-publisher-policy.md).
- **Plugin signatures** are bound to plugin_id + version + artifact SHA-256
  (`sampati-sdk sign` / `verify`); legacy unbound signatures are rejected.
  Signing proves origin + integrity only, not safety or verified status.
- **Network access** must be declared in `allowed_hosts` (specific
  hostnames, single-label `*.` wildcards only; `*`, public-suffix
  wildcards, and private/loopback hosts are rejected). Only https is
  allowed and every redirect hop is re-validated. Sandboxing in CE is
  still opt-in/off by default: plugins run with the host backend's OS user
  privileges, so install only trusted/reviewed code.
- **Playground** (`sampati-sdk run`) executes plugin code locally with your
  privileges in a child process with a stripped environment, timeout, and
  stdin/output caps, with secrets redacted from output. It is not a
  security sandbox; non-interactive runs require `--trust-local-code`.
- **Audit** (`marketplace audit`) scans file contents regardless of
  extension (including `node_modules`) and reports its coverage honestly.
  It is a guardrail for honest mistakes, not a proof of safety.

## Governance, Licensing & Contributing

- **License:** [MIT](LICENSE) — see also [NOTICE](NOTICE)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Contributor License Agreement (CLA):** [CONTRIBUTOR_LICENSE_AGREEMENT.md](CONTRIBUTOR_LICENSE_AGREEMENT.md) (one-way grant; contributors receive no licensing rights; DCO `git commit -s` required)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Security Policy:** [SECURITY.md](SECURITY.md) (`contact@vayuxsystems.com`)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)
- **Support:** [SUPPORT.md](SUPPORT.md)

## Contributors

Thanks to everyone whose pull request has been merged into this project.

[![Contributors](https://contrib.rocks/image?repo=VayuX-Systems/sampati-plugin-sdk)](https://github.com/VayuX-Systems/sampati-plugin-sdk/graphs/contributors)
