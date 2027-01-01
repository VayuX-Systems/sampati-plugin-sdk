# Contributing to `sampati-sdk`

Thank you for helping build the Sampati plugin ecosystem!


> **Branch rule (important):** All pull requests must target the **`Development`** branch. `main` is maintainer-only and reserved for verified releases — PRs opened against `main` will be asked to retarget to `Development`. Maintainers merge `Development` into `main` for releases.

---

## 1. Contributor License Agreement (CLA) & DCO Sign-Off

All contributions to this repository are governed by **[`CONTRIBUTOR_LICENSE_AGREEMENT.md`](CONTRIBUTOR_LICENSE_AGREEMENT.md)** (a one-way grant to VayuX Systems LLP granting no licensing or ownership rights to contributors) and require a **Developer Certificate of Origin (DCO)** sign-off on every commit:

```bash
git commit -s -m "feat(js-sdk): add pagination cursor helper"
```

If you forgot `-s` on your last commit:

```bash
git commit --amend --signoff --no-edit
```

Submitting a pull request with DCO-signed commits and confirming the PR checklist constitutes acceptance of [`CONTRIBUTOR_LICENSE_AGREEMENT.md`](CONTRIBUTOR_LICENSE_AGREEMENT.md).

---

## 2. Licensing & Language Boundary

`sampati-sdk` is licensed under the **MIT License** ([`LICENSE`](LICENSE)) and uses a **Rust + JavaScript/TypeScript** architecture.
- Never introduce GPL/AGPL-licensed, Python, or proprietary third-party code into `sampati-sdk`.
- Keep the SDK strictly platform-agnostic and law-agnostic (production integrations live in their own packages and may be submitted to [`marketplace/`](marketplace/) with exact commit SHA + version + SHA-256 verification per [`marketplace/PUBLISHING.md`](marketplace/PUBLISHING.md)).

---

## 3. Schema Stability & Compatibility Rules

The frozen v1 contracts in [`schemas/`](schemas/) are the compatibility backbone between plugins and Sampati CE:
- **Additive optional fields with defaults:** Permitted in minor versions; keep both TypeScript (`packages/js-sdk/src/types.ts`) and Rust (`crates/sampati-sdk/src/schemas.rs`) in sync.
- **Breaking changes:** Require an ADR in [`Sampati-CE`](https://github.com/VayuX-Systems/Sampati-CE) and a major version bump (`v2`).
- Never commit real customer data, tokens, or credentials (use sanitized synthetic fixtures only).

---

## 4. Quality Gates (Must Pass Before PR)

Run `make check-all` (or individually):

```bash
npm ci
npm run lint
npm run typecheck
npm run build
npm test
npm run coverage   # coverage report, including validator/security modules
npm run validate
node scripts/check-versions.mjs
bash scripts/dco-check.test.sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

GitHub Actions are pinned to full commit SHAs with a version comment;
Dependabot opens weekly update pull requests for GitHub Actions, npm and
Cargo (targeting `Development`). `Cargo.lock` is committed and CI builds
with `--locked`, so a stale lockfile fails CI instead of resolving
differently. The Trivy filesystem scan fails CI on CRITICAL/HIGH findings;
an accepted finding needs a `.trivyignore.yaml` entry with the CVE ID, the
reason it is accepted, and an expiry/review date. There are no accepted
findings at the time of writing, so no ignore file exists yet.

---

## 5. Reporting Issues & Security Vulnerabilities

- **Bugs / Enhancements:** Use [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/).
- **Security vulnerabilities:** Email `contact@vayuxsystems.com` privately per [`SECURITY.md`](SECURITY.md).

---

## 6. Branching & Pull Requests

- `main` is the stable branch. Day-to-day development happens on the `Development` branch.
- Open pull requests against `Development` unless a maintainer asks otherwise; maintainers merge `Development` into `main` for stable updates.
- Keep pull requests focused, describe what changed and why, and complete the pull request template checklist.

## 7. CI / DCO Gate Policy (Option A)

- CI and DCO run on **every pull request into `Development` and into `main`**,
  and on **push to `Development` and `main`** (push triggers are a safety net
  that catches anything that somehow lands without a PR). Marketplace
  verification additionally runs on pull requests touching `marketplace/**`,
  `schemas/**`, or the validator source, on pushes to `Development`/`main`,
  and on `v*` tags for release verification.
- Required checks (exact names): `JS/TS SDK (Build, Test, Validate)`,
  `Rust SDK (Fmt, Clippy, Test)`,
  `Secret Scan, SBOM & Vulnerability Scan`,
  `Verify DCO Signed-off-by trailer`, and `license/cla`. For
  marketplace/validator changes,
  `Validate Marketplace Listings, Commit Pinning & Registry Sync` also runs
  and must be green before merging. Branch rulesets require the five checks
  above on both `Development` and `main`, block deletion of both branches,
  and block force-pushes to `main`; repository admins can bypass the
  rulesets, which is an emergency path, not the normal merge path.
- DCO sign-off is required on **every commit** in a pull request or push
  (the check covers the full introduced range, not only the last commit).
- Pull requests target `Development`, never `main` directly. No direct
  pushes to `Development`/`main` in a fix round: changes land through a
  green pull request so the gate is actually exercised.
- A pull request that adds a marketplace listing may **not** also add its
  reviewer to `marketplace/maintainers.json`; allowlist changes land in a
  separate pull request reviewed by an existing named maintainer
  (CODEOWNERS requires maintainer review for `marketplace/`).

## 8. Version Source of Truth and Publishing

- The SDK version source of truth is `version` in
  `packages/js-sdk/package.json`. The root `package.json`,
  `package-lock.json`, the Cargo workspace version, and the `SDK_VERSION`
  constants in TypeScript and Rust must match it exactly;
  `node scripts/check-versions.mjs` enforces this in CI. Never hand-edit
  lockfile version fields; regenerate with `npm install --package-lock-only`
  (and `cargo generate-lockfile` for Rust).
- Scaffold templates pin `@sampati/sdk` to the exact current version (no
  caret range) while the SDK is in 0.x beta, because a caret range can pull
  breaking changes. The pin is derived from `SDK_VERSION`, never hard-coded.
- The Rust crate embeds copies of the canonical schemas and
  `marketplace/maintainers.json` under `crates/sampati-sdk/data/` so
  `cargo package` builds standalone; a drift test fails if a copy differs
  from the canonical file. Edit the canonical file, then copy it over.
- Registry publishing is dry-run by default: a `v*` tag or a default
  dispatch of `.github/workflows/release.yml` verifies, packs and runs
  publish dry-runs only. Publishing to npm (with provenance) and crates.io
  requires a maintainer to dispatch that workflow with `dry_run` turned
  off. As of 2027-01-01 neither `@sampati/sdk` on npm nor `sampati-sdk` on
  crates.io is published; until the first publish, build the SDK from this
  repository.

A new or changed validation check updates docs/parity.md and adds a case to tests/fixtures/parity-cases.json so both SDKs prove the same outcome.
