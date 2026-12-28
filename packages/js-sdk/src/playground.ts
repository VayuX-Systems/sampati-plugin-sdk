import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import yaml from "js-yaml";
import { findSecretLeaks } from "./security.js";
import type { EvidenceBatch, PluginManifest } from "./types.js";
import { PROTOCOL_VERSION } from "./types.js";
import { validateEvidenceObject } from "./validator.js";

export interface PlaygroundRunResult {
  ok: boolean;
  method: string;
  plugin_id: string;
  result?: unknown;
  error?: string;
  validation_errors: string[];
  secret_leaks: string[];
  summary: string;
}

export function runPluginPlayground(options: {
  pluginDir: string;
  method?: "manifest" | "health_check" | "collect";
  config?: Record<string, unknown>;
  secrets?: Record<string, string>;
  timeoutMs?: number;
}): PlaygroundRunResult {
  const dir = resolve(options.pluginDir);
  const method = options.method ?? "collect";
  const manifest = yaml.load(readFileSync(join(dir, "manifest.yaml"), "utf8")) as PluginManifest;
  const cmd = manifest.command ?? (manifest.entrypoint ? ["node", manifest.entrypoint] : []);
  if (cmd.length === 0) {
    return {
      ok: false,
      method,
      plugin_id: manifest.id,
      error: "Plugin manifest has no executable command or entrypoint.",
      validation_errors: [],
      secret_leaks: [],
      summary: `FAIL ${manifest.id}: no command`,
    };
  }

  const req = {
    protocol_version: PROTOCOL_VERSION,
    method,
    context:
      method === "manifest"
        ? null
        : {
            instance_id: "playground",
            org_id: "playground",
            entity_id: "playground",
            config: options.config ?? {},
            secrets: options.secrets ?? {},
          },
  };

  let rawOut: string;
  try {
    rawOut = execFileSync(cmd[0], cmd.slice(1), {
      cwd: dir,
      input: JSON.stringify(req),
      encoding: "utf8",
      timeout: options.timeoutMs ?? 15_000,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      method,
      plugin_id: manifest.id,
      error: msg,
      validation_errors: [],
      secret_leaks: [],
      summary: `FAIL ${manifest.id} (${method}): ${msg}`,
    };
  }

  const lastLine = rawOut
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .pop();
  if (!lastLine) {
    return {
      ok: false,
      method,
      plugin_id: manifest.id,
      error: "Plugin produced empty stdout.",
      validation_errors: [],
      secret_leaks: [],
      summary: `FAIL ${manifest.id}: empty stdout`,
    };
  }

  const resp = JSON.parse(lastLine) as { ok: boolean; result?: unknown; error?: string };
  const validationErrors: string[] = [];
  const secretLeaks: string[] = [];
  const knownSecrets = Object.values(options.secrets ?? {});

  if (resp.ok && method === "collect" && resp.result) {
    const batch = resp.result as EvidenceBatch;
    for (const rec of batch.records ?? []) {
      const rep = validateEvidenceObject(rec);
      validationErrors.push(...rep.errors);
      secretLeaks.push(...findSecretLeaks(rec, knownSecrets));
    }
  }

  const ok = resp.ok && validationErrors.length === 0 && secretLeaks.length === 0;
  const recordCount =
    method === "collect" && resp.ok ? ((resp.result as EvidenceBatch)?.records?.length ?? 0) : 0;
  const summary = ok
    ? method === "collect"
      ? `PASS ${manifest.id} (${method}): ${recordCount} valid evidence record(s), 0 secret leaks`
      : `PASS ${manifest.id} (${method})`
    : `FAIL ${manifest.id} (${method}): ${resp.error ?? validationErrors.concat(secretLeaks).join("; ")}`;

  return {
    ok,
    method,
    plugin_id: manifest.id,
    result: resp.result,
    error: resp.error,
    validation_errors: validationErrors,
    secret_leaks: secretLeaks,
    summary,
  };
}
