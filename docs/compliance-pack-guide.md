# Compliance Pack Authoring Guide & Legal-Review Gate

## Authoring Standards

Every control in `controls/*.yaml` should include:
- **Unique `control_id`** (e.g., `DPDP-001`) scoped to `framework` and `framework_version`.
- **Obligation vs. guidance clarity** inside `description` and `remediation`.
- **Citations** with `source`, `clause`, `excerpt`, and (for verified packs) `reviewed_by` and `reviewed_at`.
- **Counting-rules honesty**: clearly state whether a pack counts unique obligations or cross-framework mappings.
- **Evaluator invariant**: missing, stale, `partial`, or `error` evidence always evaluates to `unknown` — never `pass`.

## Legal-Review Gate (Enforced by Validator)

The marketplace validator (`packages/js-sdk/src/validator.ts`) rejects `verification.status: "verified"` for compliance packs when:
- `reviewed_by` or `reviewed_at` is missing
- `reviewed_by` matches self-claimed spoof terms (`self`, `author`, `me`, `owner`, `publisher`, `pending`) or matches `author.name`
- `verification.notes` does not document the legal-review scope and citations

Unverified packs remain discoverable with a clear warning banner until independent review completes.
