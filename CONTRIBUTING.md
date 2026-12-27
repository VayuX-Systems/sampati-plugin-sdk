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
npm run build
npm test
npm run validate
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## 5. Reporting Issues & Security Vulnerabilities

- **Bugs / Enhancements:** Use [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/).
- **Security vulnerabilities:** Email `contact@vayuxsystems.com` privately per [`SECURITY.md`](SECURITY.md).

---

## 6. Branching & Pull Requests

- `main` is the stable branch. Day-to-day development happens on the `Development` branch.
- Open pull requests against `Development` unless a maintainer asks otherwise; maintainers merge `Development` into `main` for stable updates.
- Keep pull requests focused, describe what changed and why, and complete the pull request template checklist.
