import { createHash } from "node:crypto";
import type { CollectionStatus, EvidenceRecord } from "./types.js";
import { V1_SCHEMA_VERSION } from "./types.js";

const SENSITIVE_KEY_WORDS = [
  "token",
  "secret",
  "password",
  "passwd",
  "api_key",
  "apikey",
  "private_key",
  "access_key",
  "client_secret",
  "authorization",
  "cookie",
  "credential",
  "bearer",
];

const SECRET_PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /gh[pousr]_[A-Za-z0-9_]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /sk-[A-Za-z0-9_-]{20,}/g,
  /AIza[0-9A-Za-z\-_]{30,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
];

function isSensitiveKey(key: string): boolean {
  const lower = key.toLowerCase();
  return SENSITIVE_KEY_WORDS.some((w) => lower.includes(w));
}

export function redactString(value: string, knownSecrets: Iterable<string> = []): string {
  let out = value;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  for (const pat of SECRET_PATTERNS) {
    out = out.replace(pat, "[REDACTED]");
  }
  return out;
}

export function redactSecrets<T>(payload: T, knownSecrets: Iterable<string> = []): T {
  const secrets = Array.from(knownSecrets);
  const visit = (val: unknown): unknown => {
    if (typeof val === "string") {
      return redactString(val, secrets);
    }
    if (Array.isArray(val)) {
      return val.map(visit);
    }
    if (val !== null && typeof val === "object") {
      const result: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        result[k] = isSensitiveKey(k) ? "[REDACTED]" : visit(v);
      }
      return result;
    }
    return val;
  };
  return visit(payload) as T;
}

export function findSecretLeaks(payload: unknown, knownSecrets: Iterable<string> = []): string[] {
  const secrets = Array.from(knownSecrets);
  const leaks: string[] = [];

  const walk = (val: unknown, path: string): void => {
    if (typeof val === "string") {
      if (val === "[REDACTED]") return;
      for (const secret of secrets) {
        if (secret && secret.length >= 4 && val.includes(secret)) {
          leaks.push(`${path}: contains known secret value`);
        }
      }
      for (const pat of SECRET_PATTERNS) {
        pat.lastIndex = 0;
        if (pat.test(val)) {
          leaks.push(`${path}: matches secret pattern`);
        }
      }
      return;
    }
    if (Array.isArray(val)) {
      val.forEach((item, idx) => walk(item, `${path}[${idx}]`));
      return;
    }
    if (val !== null && typeof val === "object") {
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        const nextPath = path ? `${path}.${k}` : k;
        if (isSensitiveKey(k) && typeof v === "string" && v !== "" && v !== "[REDACTED]") {
          leaks.push(`${nextPath}: unredacted sensitive key`);
          continue;
        }
        walk(v, nextPath);
      }
    }
  };

  walk(payload, "");
  return leaks;
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = canonicalize((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

export function computeEvidenceHash(input: {
  evidence_type: string;
  resource_id: string;
  source_plugin_id: string;
  collection_status: CollectionStatus;
  raw: Record<string, unknown>;
  normalized: Record<string, unknown>;
}): string {
  const canonical = canonicalize({
    collection_status: input.collection_status,
    evidence_type: input.evidence_type,
    normalized: input.normalized,
    raw: input.raw,
    resource_id: input.resource_id,
    source_plugin_id: input.source_plugin_id,
  });
  return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

export function buildEvidenceRecord(
  input: Omit<EvidenceRecord, "schema_version" | "collected_at" | "content_hash"> & {
    schema_version?: string;
    collected_at?: string;
  },
): EvidenceRecord {
  const record: EvidenceRecord = {
    schema_version: input.schema_version ?? V1_SCHEMA_VERSION,
    evidence_type: input.evidence_type,
    resource_id: input.resource_id,
    resource_name: input.resource_name,
    source_plugin_id: input.source_plugin_id,
    collection_status: input.collection_status,
    collected_at: input.collected_at ?? new Date().toISOString(),
    raw: input.raw,
    normalized: input.normalized,
    collection_error: input.collection_error ?? null,
    content_hash: null,
  };
  record.content_hash = computeEvidenceHash(record);
  return record;
}

export class NetworkSandboxError extends Error {
  constructor(host: string) {
    super(`Blocked undeclared outbound network host '${host}' (not in manifest allowed_hosts)`);
    this.name = "NetworkSandboxError";
  }
}

export class NetworkSandbox {
  private readonly allowedHosts: Set<string>;

  constructor(allowedHosts: Iterable<string>) {
    this.allowedHosts = new Set(Array.from(allowedHosts, (h) => h.trim().toLowerCase()).filter(Boolean));
  }

  assertAllowed(url: string): void {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    for (const pattern of this.allowedHosts) {
      if (pattern === host) return;
      if (pattern.startsWith("*.") && host.endsWith(pattern.slice(1))) return;
    }
    throw new NetworkSandboxError(host);
  }

  wrapFetch(fetchImpl: typeof globalThis.fetch = globalThis.fetch): typeof globalThis.fetch {
    return (input, init) => {
      const targetUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      this.assertAllowed(targetUrl);
      return fetchImpl(input, init);
    };
  }
}
