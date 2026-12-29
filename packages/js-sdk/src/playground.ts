import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve, sep } from "node:path";
import yaml from "js-yaml";
import { findSecretLeaks, redactSecrets, redactString } from "./security.js";
import type { EvidenceBatch, PluginManifest } from "./types.js";
import { PROTOCOL_VERSION } from "./types.js";
import { validateEvidenceObject } from "./validator.js";

export interface PlaygroundRunResult {
  ok: boolean;
  method: string;
  plugin_id: string;
  plugin_version?: string;
  /** SHA-256 of the entrypoint file that was executed. */
  entrypoint_sha256?: string;
  failure_kind?:
    | "unidentified-plugin"
    | "untrusted"
    | "stdin-cap"
    | "output-cap"
    | "timeout"
    | "child-exit"
    | "invalid-response"
    | "validation";
  result?: unknown;
  error?: string;
  validation_errors: string[];
  secret_leaks: string[];
  summary: string;
}

export const PLAYGROUND_TRUST_WARNING =
  "Playground executes plugin code locally with your privileges. Only run plugins you trust; this is not a security sandbox.";

const DEFAULT_MAX_STDIN_BYTES = 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
const HARD_MAX_BYTES = 16 * 1024 * 1024;

/** Redact secrets, known values, and home/temp paths from any playground text. */
export function redactPlaygroundText(text: string, knownSecrets: Iterable<string> = []): string {
  let out = redactString(text, knownSecrets);
  const home = homedir();
  if (home && home !== "/") out = out.split(home).join("~");
  // Collapse stack traces to the message: never print CLI-internal frames.
  out = out
    .split("\n")
    .filter((line) => !/^\s+at\s+/.test(line))
    .join("\n")
    .trim();
  return out;
}

function fail(
  method: string,
  pluginId: string,
  kind: NonNullable<PlaygroundRunResult["failure_kind"]>,
  message: string,
  knownSecrets: string[],
  extra: Partial<PlaygroundRunResult> = {},
): PlaygroundRunResult {
  const clean = redactPlaygroundText(message, knownSecrets);
  return {
    ok: false,
    method,
    plugin_id: pluginId,
    failure_kind: kind,
    error: clean,
    validation_errors: [],
    secret_leaks: [],
    summary: `FAIL ${pluginId} (${method}): ${clean}`,
    ...extra,
  };
}

/**
 * Run a plugin once in a child process. Trust model: this executes local
 * plugin code with the developer's privileges (env stripped to an allowlist,
 * cwd = plugin dir, timeout + stdin/output caps). It is NOT a sandbox.
 * Callers in non-interactive mode must pass trustLocalCode explicitly
 * (CLI: --trust-local-code).
 */
export function runPluginPlayground(options: {
  pluginDir: string;
  method?: "manifest" | "health_check" | "collect";
  config?: Record<string, unknown>;
  secrets?: Record<string, string>;
  timeoutMs?: number;
  trustLocalCode?: boolean;
  maxStdinBytes?: number;
  maxOutputBytes?: number;
  expectedPluginId?: string;
}): PlaygroundRunResult {
  const dir = resolve(options.pluginDir);
  const method = options.method ?? "collect";
  const knownSecrets = Object.values(options.secrets ?? {});

  if (options.trustLocalCode === false) {
    return fail(method, "unknown", "untrusted",
      `${PLAYGROUND_TRUST_WARNING} Re-run with explicit trust confirmation (--trust-local-code) to proceed.`,
      knownSecrets);
  }

  let manifest: PluginManifest;
  try {
    manifest = yaml.load(readFileSync(join(dir, "manifest.yaml"), "utf8")) as PluginManifest;
  } catch {
    return fail(method, "unknown", "unidentified-plugin",
      "Refusing to run unidentified plugin: manifest.yaml is missing or unreadable.",
      knownSecrets);
  }
  if (!manifest?.id?.trim() || !manifest?.version?.trim()) {
    return fail(method, manifest?.id ?? "unknown", "unidentified-plugin",
      "Refusing to run unidentified plugin: manifest.yaml must declare id and version.",
      knownSecrets);
  }
  if (options.expectedPluginId && options.expectedPluginId !== manifest.id) {
    return fail(method, manifest.id, "unidentified-plugin",
      `Plugin id mismatch: expected '${options.expectedPluginId}', manifest declares '${manifest.id}'.`,
      knownSecrets, { plugin_version: manifest.version });
  }

  const cmd = manifest.command ?? (manifest.entrypoint ? ["node", manifest.entrypoint] : []);
  if (cmd.length === 0) {
    return fail(method, manifest.id, "unidentified-plugin",
      "Plugin manifest has no executable command or entrypoint.",
      knownSecrets, { plugin_version: manifest.version });
  }

  // Verify the executed file lives inside the plugin directory and hash it.
  const entryArg = cmd.slice(1).find((a) => a.includes("/") || /\.(js|mjs|cjs|py|yaml|yml)$/.test(a))
    ?? manifest.entrypoint;
  let entrypointSha256: string | undefined;
  if (entryArg) {
    const entryPath = resolve(dir, entryArg);
    const rootReal = existsSync(dir) ? realpathSync(dir) : dir;
    let entryReal: string;
    try {
      entryReal = realpathSync(entryPath);
    } catch {
      return fail(method, manifest.id, "unidentified-plugin",
        `Refusing to run: entrypoint '${entryArg}' does not exist inside the plugin directory.`,
        knownSecrets, { plugin_version: manifest.version });
    }
    if (entryReal !== rootReal && !entryReal.startsWith(rootReal + sep)) {
      return fail(method, manifest.id, "unidentified-plugin",
        `Refusing to run: entrypoint '${entryArg}' resolves outside the plugin directory.`,
        knownSecrets, { plugin_version: manifest.version });
    }
    entrypointSha256 = createHash("sha256").update(readFileSync(entryReal)).digest("hex");
  }
  const identity = `${manifest.id} v${manifest.version} sha256:${(entrypointSha256 ?? "unknown").slice(0, 12)}`;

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
  const stdinText = JSON.stringify(req);
  const maxStdin = Math.min(options.maxStdinBytes ?? DEFAULT_MAX_STDIN_BYTES, HARD_MAX_BYTES);
  if (Buffer.byteLength(stdinText, "utf8") > maxStdin) {
    return fail(method, manifest.id, "stdin-cap",
      `Playground input exceeds stdin cap (${maxStdin} bytes); refusing to run.`,
      knownSecrets, { plugin_version: manifest.version, entrypoint_sha256: entrypointSha256 });
  }
  const maxOutput = Math.min(options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES, HARD_MAX_BYTES);

  let rawOut: string;
  try {
    rawOut = execFileSync(cmd[0], cmd.slice(1), {
      cwd: dir,
      input: stdinText,
      encoding: "utf8",
      timeout: options.timeoutMs ?? 15_000,
      maxBuffer: maxOutput,
      killSignal: "SIGKILL",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: dir,
        LANG: process.env.LANG ?? "C.UTF-8",
      },
    });
  } catch (err) {
    const e = err as { code?: string; signal?: string; message?: string; stdout?: string; stderr?: string };
    const rawMsg = [e.stderr, e.stdout, e.message].filter(Boolean).join("\n") || String(err);
    if (e.code === "ETIMEDOUT" || e.signal === "SIGKILL") {
      // execFileSync timeout and maxBuffer both surface as kills; message tells them apart.
      const isBuffer = /maxBuffer|ENOBUFS/i.test(rawMsg);
      return fail(method, manifest.id, isBuffer ? "output-cap" : "timeout",
        isBuffer
          ? `Plugin output exceeded cap (${maxOutput} bytes) and was killed.`
          : `Plugin timed out after ${options.timeoutMs ?? 15_000}ms and was killed.`,
        knownSecrets, { plugin_version: manifest.version, entrypoint_sha256: entrypointSha256 });
    }
    if (e.code === "ENOBUFS" || /maxBuffer/i.test(rawMsg)) {
      return fail(method, manifest.id, "output-cap",
        `Plugin output exceeded cap (${maxOutput} bytes) and was killed.`,
        knownSecrets, { plugin_version: manifest.version, entrypoint_sha256: entrypointSha256 });
    }
    return fail(method, manifest.id, "child-exit", rawMsg, knownSecrets, {
      plugin_version: manifest.version,
      entrypoint_sha256: entrypointSha256,
    });
  }

  const lastLine = rawOut.split("\n").map((l) => l.trim()).filter(Boolean).pop();
  if (!lastLine) {
    return fail(method, manifest.id, "invalid-response", "Plugin produced empty stdout.",
      knownSecrets, { plugin_version: manifest.version, entrypoint_sha256: entrypointSha256 });
  }

  let resp: { ok: boolean; result?: unknown; error?: string };
  try {
    resp = JSON.parse(lastLine) as { ok: boolean; result?: unknown; error?: string };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return fail(method, manifest.id, "invalid-response",
      `Invalid JSON response from plugin: ${msg}`,
      knownSecrets, { plugin_version: manifest.version, entrypoint_sha256: entrypointSha256 });
  }
  const validationErrors: string[] = [];
  const secretLeaks: string[] = [];

  if (resp.ok && method === "health_check") {
    const hc = resp.result as { ok?: boolean; message?: string } | null;
    if (!hc || typeof hc.ok !== "boolean" || !hc.ok) {
      validationErrors.push(`health_check reported ok=${String(hc?.ok)}: ${hc?.message ?? "unhealthy"}`);
    }
  }
  if (resp.ok && method === "collect") {
    const batch = resp.result as EvidenceBatch | null;
    if (!batch || !Array.isArray(batch.records)) {
      validationErrors.push("collect result must be an EvidenceBatch object with a 'records' array.");
    } else {
      for (const rec of batch.records) {
        const rep = validateEvidenceObject(rec);
        validationErrors.push(...rep.errors);
        secretLeaks.push(...findSecretLeaks(rec, knownSecrets));
      }
    }
  }

  const ok = resp.ok && validationErrors.length === 0 && secretLeaks.length === 0;
  const recordCount =
    method === "collect" && resp.ok ? ((resp.result as EvidenceBatch)?.records?.length ?? 0) : 0;
  const cleanError = resp.error ? redactPlaygroundText(resp.error, knownSecrets) : undefined;
  const cleanValidation = validationErrors.map((v) => redactPlaygroundText(v, knownSecrets));
  const summary = ok
    ? method === "collect"
      ? `[${identity}] PASS ${manifest.id} (${method}): ${recordCount} valid evidence record(s), 0 secret leaks`
      : `[${identity}] PASS ${manifest.id} (${method})`
    : `[${identity}] FAIL ${manifest.id} (${method}): ${cleanError ?? cleanValidation.concat(secretLeaks).join("; ")}`;

  return {
    ok,
    method,
    plugin_id: manifest.id,
    plugin_version: manifest.version,
    entrypoint_sha256: entrypointSha256,
    ...(ok ? {} : { failure_kind: "validation" as const }),
    result: redactSecrets(resp.result, knownSecrets),
    error: cleanError,
    validation_errors: cleanValidation,
    secret_leaks: secretLeaks,
    summary: redactPlaygroundText(summary, knownSecrets),
  };
}
