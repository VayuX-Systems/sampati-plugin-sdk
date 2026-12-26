# Contributing to `sampati-plugin-sdk`

Thank you for helping build the Sampati plugin ecosystem!

---

## 1. Contributor License Agreement (CLA) & DCO Sign-Off

All contributions to this repository are governed by **[`CONTRIBUTOR_LICENSE_AGREEMENT.md`](CONTRIBUTOR_LICENSE_AGREEMENT.md)** (a one-way grant to VayuX Systems LLP granting no licensing or ownership rights to contributors) and require a **Developer Certificate of Origin (DCO)** sign-off on every commit:

```bash
git commit -s -m "feat: add pagination cursor helper"
```

If you forgot `-s` on your last commit:

```bash
git commit --amend --signoff --no-edit
```

Submitting a pull request with DCO-signed commits and confirming the PR checklist constitutes acceptance of [`CONTRIBUTOR_LICENSE_AGREEMENT.md`](CONTRIBUTOR_LICENSE_AGREEMENT.md).

---

## 2. Licensing Boundary

`sampati-plugin-sdk` is licensed under the **MIT License** ([`LICENSE`](LICENSE)).
- Never introduce GPL/AGPL-licensed or proprietary third-party code into `sampati-plugin-sdk`.
- Keep the SDK strictly platform-agnostic and law-agnostic (real production AWS/GitHub/Zoho/DPDP plugins belong in their own separate packages, while `examples/` contains only tiny contract-test fixtures marked `is_reference_fixture: true`).

---

## 3. Schema Stability & Compatibility Rules

The frozen v1 contracts in [`schemas/`](schemas/) are the compatibility backbone between plugins and Sampati CE:
- **Additive optional fields with defaults:** Permitted in minor versions; regenerate schemas with `sampati-sdk export-schemas --out schemas` and update tests.
- **Breaking changes:** Require an ADR in [`sampati-ce`](https://github.com/VayuX-Systems/sampati) and a major version bump (`v2`).
- Never commit real customer data, tokens, or credentials (use sanitized synthetic fixtures only).

---

## 4. Quality Gates (Must Pass Before PR)

Run locally (or `make check-all`):

```bash
.venv/bin/ruff check src tests examples
.venv/bin/ruff format --check src tests examples
.venv/bin/mypy src
.venv/bin/sampati-sdk export-schemas --out schemas --check
.venv/bin/sampati-sdk validate examples/reference-platform
.venv/bin/sampati-sdk validate examples/reference-compliance
.venv/bin/pytest --cov
```

Coverage gate: **80%+** branch coverage (`fail_under = 80`).

---

## 5. Reporting Issues & Security Vulnerabilities

- **Bugs / Enhancements:** Use [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/).
- **Security vulnerabilities:** Email `contact@vayuxsystems.com` privately per [`SECURITY.md`](SECURITY.md).
