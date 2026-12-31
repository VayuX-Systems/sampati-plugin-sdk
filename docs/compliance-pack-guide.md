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

### Auto-mapping: declare your control list

You do not have to map every control by hand. Declare your plugin's
control list in `manifest.yaml` and Sampati auto-maps it against the
common control catalogue on install/sync:

```yaml
provides_controls:
  - id: "mfa"                              # your plugin-local id
    title: "Admin MFA enforced"
    common_control_id: "IAM-07"            # exact ID, if you know it
  - id: "seal"
    title: "Parcel seal check"             # no exact ID: matched on
    category: "physical"                   # title/keywords instead
    keywords: ["tamper seal"]
```

What happens to each declared control:

- **Exact ID** (`common_control_id`, `provides_common_controls`, or a
  `mapping_file` entry): mapped directly. If that ID is not in the
  catalogue yet, your control is added under it with your plugin
  recorded as the source.
- **Strong title/keyword match**: stored as a draft mapping awaiting
  human review. It never auto-passes anything until a person approves
  it.
- **Weak or ambiguous match**: waits in the review queue with no
  mapping at all. Your control keeps being evaluated directly.
- **Unique control** (nothing in the catalogue is close): added to the
  catalogue automatically with your plugin as its source, so the next
  plugin that needs the same control reuses it instead of duplicating.

Compliance pack control rows are auto-mapped the same way when the pack
is installed, so a pack with no declaration at all still maps; the
declaration above is how you assert exact IDs and keywords.

### What the validator checks

- Every declared common-control ID must be well-formed (for example `IAM-07`) and listed once. In `provides_common_controls`, when the validator is given the list of known common controls, the ID must exist in that list. In `provides_controls`, an ID the catalogue does not have yet is only a warning — that is how a plugin brings a new control, and auto-mapping adds it with the plugin as source. `provides_controls` entry ids must be unique, with a title on every entry.
- A declared `mapping_file` must exist inside the plugin directory, every `control_id` in it must be a real control in your pack, `superset` entries must carry a `delta`, and `related` entries must not.

See `examples/example-compliance-plugin/` for a worked pack-side example. For the evidence side, scaffold a TypeScript platform plugin with `sampati-sdk init platform`. Python is not supported: the legacy `examples/example-python-platform-plugin/` directory is unsupported, must not be copied, and its removal is tracked in issue #66.

## Legal-Review Gate (Enforced by Validator)

The marketplace validator (`packages/js-sdk/src/validator.ts`) rejects `verification.status: "verified"` for compliance packs when:
- `reviewed_by` or `reviewed_at` is missing
- `reviewed_by` matches self-claimed spoof terms (`self`, `author`, `me`, `owner`, `publisher`, `pending`) or matches `author.name`
- `verification.notes` does not document the legal-review scope and citations

Unverified packs remain discoverable with a clear warning banner until independent review completes.
