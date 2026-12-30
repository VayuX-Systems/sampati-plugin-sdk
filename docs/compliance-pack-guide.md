# Compliance Pack Authoring Guide & Legal-Review Gate

## Authoring Standards

Every control in `controls/*.yaml` should include:
- **Unique `control_id`** (e.g., `DPDP-001`) scoped to `framework` and `framework_version`.
- **Obligation vs. guidance clarity** inside `description` and `remediation`.
- **Citations** with `source`, `clause`, `excerpt`, and (for verified packs) `reviewed_by` and `reviewed_at`.
- **Counting-rules honesty**: clearly state whether a pack counts unique obligations or cross-framework mappings.
- **Evaluator invariant**: missing, stale, `partial`, or `error` evidence always evaluates to `unknown` — never `pass`.

## Common Controls (Optional)

The same real-world control — for example, MFA for privileged access — appears in many frameworks under different clause numbers. Common controls give each such control one stable ID (category prefix + number, for example `IAM-07`), so a user does the work once and one set of evidence can satisfy every framework that asks for it.

Declaring common controls is optional. A plugin or pack that does not declare anything keeps working exactly as before; evidence still matches controls by evidence type.

### If your plugin collects evidence (platform plugin)

List the common controls your evidence can satisfy in `manifest.yaml`:

```yaml
provides_common_controls:
  - "IAM-07"
  - "LOG-02"
common_controls_version: ">=1.0.0"
```

Marketplace listings can carry the same `provides_common_controls` list. Older listings without it stay valid.

### If you write a compliance pack

Point `mapping_file` in `manifest.yaml` at a file that links your pack's controls to common controls:

```yaml
mapping_file: "mappings.yaml"
common_controls_version: ">=1.0.0"
```

```yaml
# mappings.yaml
schema_version: "1.0.0"
mappings:
  - control_id: "EXAMPLE-001"        # a control_id from your controls file
    common_control_id: "IAM-07"
    mapping_type: "equivalent"
    confidence: "high"
    review_status: "draft"
```

`mapping_type` says how your framework control relates to the common control:

- **`equivalent`** — satisfying the common control satisfies your control.
- **`subset`** — your control asks for less than the common control, so a common-control pass also passes yours.
- **`superset`** — your control asks for more. You must add a `delta` describing the extra part in plain language; that extra part is checked separately, so a common-control pass alone only partly satisfies your control.
- **`related`** — linked for information only. It never passes your control by itself, and it must not carry a `delta`.

Be honest about `confidence` and `review_status`: a mapping stays `draft` until a qualified reviewer has checked it. When you are unsure whether your control asks for more than the common control, use `superset` with a delta — claiming `equivalent` by mistake can pass a control that should not pass.

### What the validator checks

- Every declared common-control ID must be well-formed (for example `IAM-07`), listed once, and — when the validator is given the list of known common controls — must actually exist in that list. A wrong ID fails with a message naming the ID.
- A declared `mapping_file` must exist inside the plugin directory, every `control_id` in it must be a real control in your pack, `superset` entries must carry a `delta`, and `related` entries must not.

See `examples/example-compliance-plugin/` for a worked pack-side example. For the evidence side, scaffold a TypeScript platform plugin with `sampati-sdk init platform`. Python is not supported: the legacy `examples/example-python-platform-plugin/` directory is unsupported, must not be copied, and its removal is tracked in issue #66.

## Legal-Review Gate (Enforced by Validator)

The marketplace validator (`packages/js-sdk/src/validator.ts`) rejects `verification.status: "verified"` for compliance packs when:
- `reviewed_by` or `reviewed_at` is missing
- `reviewed_by` matches self-claimed spoof terms (`self`, `author`, `me`, `owner`, `publisher`, `pending`) or matches `author.name`
- `verification.notes` does not document the legal-review scope and citations

Unverified packs remain discoverable with a clear warning banner until independent review completes.
