# 06 — Plugin SDK & Complete Plugin Lifecycle

This guide covers building, packaging, validating, installing, running, updating, and **cleanly removing** both plugin types in Sampati V1.

---

## The Two Plugin Types

| Aspect | Platform Plugin | Compliance Plugin |
|---|---|---|
| Base class | `sampati_sdk.PlatformPlugin` | `sampati_sdk.CompliancePlugin` |
| Entry-point group | `sampati.platform_plugins` | `sampati.compliance_plugins` |
| Knows about laws? | **Never.** Only talks to one external system. | **Yes.** Encodes exactly one law or framework. |
| Outputs | `EvidenceBatch` containing `EvidenceRecord`s (raw + normalized) | `list[ControlDefinition]`, optional Python `check_functions()`, optional `law_corpus()` |
| Dashboard config | Generated dynamically from `manifest.config_schema` | Read-only synced catalog in `/controls` & `/findings` |
| How added at runtime | Install Python package → `POST /v1/plugins/sync` (or restart) → create `PluginInstance` via UI/API | Install Python package → `POST /v1/plugins/sync` (or `sampati-ce sync-plugins` / restart) |
| How removed cleanly | Delete `PluginInstance` (wipes `encrypted_secrets`, keeps immutable `evidence`) → `pip uninstall` → `POST /v1/plugins/sync` | `pip uninstall` → `POST /v1/plugins/sync` (prunes stale `controls` + `framework_chunks`; preserves historical `findings` / `audit_events`) |

---

## Frozen v1 Contracts ([`schemas/`](../schemas/))

1. **`plugin-manifest.v1.schema.json`:** `schema_version` (`1.0.0`), namespaced dot-lowercase `id` (e.g. `github.org`, `in.dpdp`), SemVer `version`, `plugin_type` (`platform`\|`compliance`), `entrypoint`, `permissions` (`read_only: true`), `provides_evidence_types` / `requires_evidence_types`, `framework` & `framework_version` (for compliance), `config_schema` (`string`\|`integer`\|`boolean`\|`select`\|`secret`\|`url`\|`textarea`; secret fields cannot have defaults).
2. **`evidence-record.v1.schema.json`:** `evidence_type` (dot snake_case), `resource_id`, `resource_name`, `source_plugin_id`, `collection_status` (`complete`\|`partial`\|`error`), UTC `collected_at`, `raw`, `normalized`, `collection_error`, `content_hash` (SHA-256).
3. **`control-definition.v1.schema.json`:** `control_id`, `framework`, `framework_version`, `title`, `description`, `severity`, `requires`, `max_evidence_age_hours`, `rule` (`yaml`\|`python`\|`manual`), `manual_evidence`, `citations` (with clause, excerpt, `reviewed_by`, `reviewed_at`), `remediation`.

### Supported Deterministic Rule Operators (YAML)

`equals`, `not_equals`, `in`, `not_in`, `exists`, `gt`, `gte`, `lt`, `lte`, `regex`, `contains`, `len_gte`, `len_lte` — composed under `all_of`, `any_of`, `none_of`, with `quantifier: all | any`.

**Non-negotiable evaluator invariant:** missing, stale (`collected_at` older than `max_evidence_age_hours`), `partial`, or `error` evidence **always** returns `unknown` — never `pass`.

---

## Packaging Rule (Critical for Wheels & Docker!)

> **Always include `manifest.yaml`, `fixtures/`, and `controls/*.yaml` inside your built wheel via Hatchling `force-include`!**
> Otherwise `pip install` (editable=false, as in Docker images) won't find those files at runtime.

`sampati-sdk init` generates this automatically in `pyproject.toml`:

```toml
[tool.hatch.build.targets.wheel]
packages = ["src/sampati_plugin_mytool"]

[tool.hatch.build.targets.wheel.force-include]
"manifest.yaml" = "sampati_plugin_mytool/manifest.yaml"
"controls/controls.yaml" = "sampati_plugin_mytool/controls/controls.yaml"  # compliance plugins
```

And resolve assets relative to `__file__` first (wheel path), falling back to `parents[2]` (source checkout).

---

## Step-by-Step Lifecycle Walkthrough

### 1. Scaffold both plugins

```bash
sampati-sdk init platform "My Tool" --out ./my-plugins
sampati-sdk init compliance "My Framework" --out ./my-plugins
```

### 2. Validate against frozen v1 JSON Schemas

```bash
sampati-sdk validate ./my-plugins/sampati-plugin-my-tool
sampati-sdk validate ./my-plugins/sampati-plugin-my-framework
```

Also run `run_platform_contract_test(plugin, context)` and `run_compliance_contract_test(plugin)` from `sampati_sdk.testing` in your plugin's pytest suite (checks schema conformance, unique control IDs, registered Python check functions, and leaked secret literals).

### 3. Use SDK resilience & security helpers

In platform plugins:
- `context.sanitize(payload)` — scrubs sensitive keys and known secret values before returning records.
- `retry_async(...)` — exponential backoff + bounded jitter.
- `AsyncRateLimiter(rate_per_second, burst)` — async token-bucket limiter.
- `paginate_cursor(fetch_page, max_pages=100, rate_limiter=...)` — safe pagination with cursor-loop detection.

### 4. Install plugin packages into Sampati CE

In production, install reviewed plugin packages/wheels into the backend image (e.g., in a derived Dockerfile `FROM` your CE image):

```dockerfile
RUN pip install --no-cache-dir ./wheels/sampati_plugin_my_tool-0.1.0-py3-none-any.whl \
                               ./wheels/sampati_plugin_my_framework-0.1.0-py3-none-any.whl
```

In local dev venvs (e.g., when running `sampati-ce` alongside your plugin checkout):

```bash
uv pip install --python ../sampati-ce/backend/.venv/bin/python \
  -e ./my-plugins/sampati-plugin-my-tool \
  -e ./my-plugins/sampati-plugin-my-framework
```

### 5. Discover & Sync (without editing core or UI!)

- Call `POST /v1/plugins/sync` (as `admin`), click **Sync & prune plugins** on `/plugins`, run `sampati-ce sync-plugins`, or restart `api` & `worker`.
- `api` reloads entry points via `importlib.invalidate_caches()`, upserts compliance `controls` + `framework_chunks`, and logs `plugins.reconciled` in `audit_events`.
- **Important for `worker`:** Restart the ARQ `worker` container too whenever new Python packages are installed/uninstalled so queued jobs run with the matching plugin versions!

### 6. Connect, Test, Collect & Evaluate

1. Navigate to `/plugins` → click **Connect plugin** on the platform plugin card (form rendered dynamically from `manifest.config_schema`).
2. Submit config + secrets (`POST /v1/plugins/instances`). Secret values go strictly into `encrypted_secrets` (`MultiFernet`).
3. Click **Test health** (`POST /v1/plugins/instances/{id}/test`).
4. Click **Collect & evaluate** (`POST /v1/plugins/instances/{id}/collect?mode=queue` for Redis/ARQ or `sync` for immediate execution).
5. Inspect immutable snapshots on `/evidence`, deterministic findings + history + evidence trail + citations on `/findings`, and synced rules + AI mapping suggestions on `/controls`.
6. Optional lifecycle operations: **Rotate secret**, **Pause/Resume** (`PATCH` `enabled: false/true`).

### 7. Remove a Platform Plugin

1. Click the trash icon (or `DELETE /v1/plugins/instances/{id}` as `admin`).
   - Deletes the `plugin_instances` row **and** all owned `encrypted_secrets` rows.
   - Leaves immutable `evidence` rows untouched (migration `0004` removed the cascading FK) and records `plugin.instance.deleted` in `audit_events`.
2. Uninstall the package: `pip uninstall -y sampati-plugin-my-tool`.
3. Call `POST /v1/plugins/sync` and restart `worker`. The plugin disappears from `/v1/plugins/catalog`.

### 8. Remove a Compliance Plugin

1. Uninstall the package: `pip uninstall -y sampati-plugin-my-framework`.
2. Call `POST /v1/plugins/sync` (or click **Sync & prune plugins**, or run `sampati-ce sync-plugins`) and restart `worker`.
   - `reconcile_compliance_plugins()` **deletes** stale `controls` and `framework_chunks` for the removed framework.
   - Preserves historical `findings`, `finding_history`, `evidence`, and `audit_events` for auditability.
   - Returns `{synced_controls, pruned_controls, pruned_chunks}`.

---

## Security Policy for Beta

During Beta, plugins run **in-process** inside Sampati CE (`api` and `worker`). Only install VayuX-built or security-reviewed plugin packages until cryptographic plugin signing and container sandboxing ship.
