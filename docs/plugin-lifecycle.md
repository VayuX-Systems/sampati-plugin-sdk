# Plugin SDK & Complete Plugin Lifecycle (JS/TS & Rust)

This guide covers building, validating, testing, installing, running, and cleanly removing both **platform** and **compliance** plugins in Sampati's Rust + JavaScript/TypeScript architecture.

---

## The Two Plugin Types

| Aspect | Platform Plugin | Compliance Plugin |
|---|---|---|
| SDK Interface | `@sampati/sdk` `PlatformPlugin` or Rust `sampati_sdk::PlatformPlugin` | Declarative `controls/*.yaml` + optional `CompliancePlugin` subprocess checks |
| Knows about laws? | **Never.** Only talks to one external system. | **Yes.** Encodes exactly one law or framework. |
| Outputs | `EvidenceBatch` containing `EvidenceRecord`s (raw + normalized) | `ControlDefinition[]`, optional `checkFunctions()`, optional `corpus/*.yaml` |
| Dashboard config | Generated dynamically from `manifest.config_schema` | Read-only synced catalog in `/controls` & `/findings` |
| How added at runtime | Place built plugin dir under `SAMPATI_PLUGINS_DIR` → `POST /v1/plugins/sync` → connect via UI/API | Place plugin dir under `SAMPATI_PLUGINS_DIR` → `POST /v1/plugins/sync` |
| How removed cleanly | Delete `PluginInstance` (wipes `encrypted_secrets`, keeps immutable `evidence`) → remove dir → `POST /v1/plugins/sync` | Remove dir → `POST /v1/plugins/sync` (prunes stale `controls` + `framework_chunks`; preserves historical `findings` / `audit_events`) |

---

## Frozen v1 Contracts ([`schemas/`](../schemas/))

1. **`plugin-manifest.v1.schema.json`:** `schema_version` (`1.0.0`), namespaced dot-lowercase `id` (e.g. `github.org`, `in.dpdp`), SemVer `version`, `plugin_type` (`platform`\|`compliance`), `runtime` (`node`\|`binary`\|`yaml`), `entrypoint`, optional `command` array (e.g. `["node", "dist/plugin.js"]`), `permissions` (`read_only: true`), `provides_evidence_types` / `requires_evidence_types`, `framework` & `framework_version`, `config_schema` (`string`\|`integer`\|`boolean`\|`select`\|`secret`\|`url`\|`textarea`; secret fields cannot have defaults). Optional common-control declaration: `provides_common_controls` (common controls this plugin's evidence can satisfy, e.g. `["IAM-07"]`), `mapping_file` (compliance packs: relative path to the file linking the pack's controls to common controls, see `control-mapping.v1.schema.json`), and `common_controls_version`. Manifests without these fields stay valid and behave exactly as before.
2. **`evidence-record.v1.schema.json`:** `evidence_type`, `resource_id`, `resource_name`, `source_plugin_id`, `collection_status` (`complete`\|`partial`\|`error`), UTC `collected_at`, `raw`, `normalized`, `collection_error`, `content_hash` (SHA-256).
3. **`control-definition.v1.schema.json`:** `control_id`, `framework`, `framework_version`, `title`, `description`, `severity`, `requires`, `max_evidence_age_hours`, `rule` (`yaml`\|`manual`\|`subprocess`), `manual_evidence`, `citations` (`clause`, `excerpt`, `reviewed_by`, `reviewed_at`), `remediation`.
4. **`plugin-protocol.v1.schema.json`:** Frozen stdin/stdout JSON protocol (`manifest`, `health_check`, `collect`, `evaluate_check`).

### Supported Deterministic Rule Operators (YAML)

`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`, `not_contains`, `regex`, `exists`, `not_exists` — composed under `all_of`, `any_of`, `none_of`, with `quantifier: all | any`.

**Non-negotiable evaluator invariant:** Missing, stale (`collected_at` older than `max_evidence_age_hours`), `partial`, or `error` evidence **always** evaluates to `unknown` — never `pass`.

---

## Step-by-Step Lifecycle Walkthrough

### 1. Scaffold & Build Both Plugins (TypeScript/JavaScript)

```bash
sampati-sdk init platform "My Tool" --out ./my-plugins
sampati-sdk init compliance "My Framework" --out ./my-plugins

cd ./my-plugins/sampati-plugin-my-tool && npm install && npm run build
```

### 2. Validate Against Frozen v1 JSON Schemas

```bash
sampati-sdk validate ./my-plugins/sampati-plugin-my-tool
sampati-sdk validate ./my-plugins/sampati-plugin-my-framework
```

Run `runPlatformContractTest` / `runComplianceContractTest` (JS) or `run_platform_contract_test` / `run_compliance_contract_test` (Rust) in your plugin test suite to verify schema conformance and check for leaked secret literals.

### 3. Install into Sampati Community Edition

Copy or mount your built plugin directory (containing `manifest.yaml`, `dist/` or compiled binary, and `controls/*.yaml`) under `SAMPATI_PLUGINS_DIR` (e.g., `/plugins/my-tool`), then trigger:
- `POST /v1/plugins/sync` (as `admin`), or click **Sync & prune plugins** on `/plugins`, or run `sampati-ce sync-plugins`.

---

## Security Policy

Platform plugins and custom compliance check executables run as child processes (`env_clear()`, timeout enforced, stdin/stdout JSON). Sampati CE does **not** enforce an OS-level sandbox yet — plugins run with the host backend's OS user privileges, so review third-party plugin code carefully before installing.
