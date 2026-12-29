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
  constructor(host: string, reason?: string) {
    super(
      reason ??
        `Blocked undeclared outbound network host '${host}' (not in manifest allowed_hosts)`,
    );
    this.name = "NetworkSandboxError";
  }
}

/** Normalise a hostname / allowed_hosts entry: lowercase, strip trailing dot. */
export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

const PUBLIC_SUFFIX_WILDCARDS = new Set([
  "com", "net", "org", "io", "dev", "app", "co", "in", "co.in", "com.in", "net.in",
  "org.in", "ac.in", "gov.in", "co.uk", "org.uk", "com.au", "co.nz", "com.br",
  "co.jp", "com.cn", "co.kr", "com.sg", "com.mx", "co.za",
]);

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":");
}

/** True for loopback/private/link-local/CGNAT/ULA literal hosts and internal names. */
export function isPrivateOrLoopbackHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost).replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    host === "instance-data"
  ) {
    return true;
  }
  // IPv4 in dotted, short (127.1), or single-integer form.
  let octets: number[] | null = null;
  if (/^\d+$/.test(host)) {
    const n = Number(host);
    if (n >= 0 && n <= 0xffffffff) {
      octets = [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
    }
  } else if (/^[\d.]+$/.test(host)) {
    const parts = host.split(".").filter(Boolean).map(Number);
    if (parts.length >= 1 && parts.length <= 4 && parts.every((x) => x >= 0 && x <= 255)) {
      // 127.1 means 127.0.0.1; pad middle octets with zeros.
      octets =
        parts.length === 4
          ? parts
          : [parts[0], ...Array(4 - parts.length).fill(0), ...parts.slice(1)];
    } else if (parts.length > 0) {
      return true; // malformed numeric host: fail closed
    }
  }
  if (octets) {
    const [a, b] = octets;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || // CGNAT 100.64.0.0/10
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 240
    );
  }
  if (host.includes(":")) {
    // IPv6: loopback, unspecified, link-local fe80::/10, ULA fc00::/7, v4-mapped private.
    const h = host.toLowerCase();
    if (h === "::1" || h === "::") return true;
    if (/^fe[89ab]/.test(h)) return true;
    if (/^f[cd]/.test(h)) return true;
    const mapped = /::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
    if (mapped) return isPrivateOrLoopbackHost(mapped[1]);
    return false;
  }
  return false;
}

/**
 * Validate one allowed_hosts entry. Returns an error string, or null when valid.
 * Entries are hostnames only, optionally with a single leading "*." wildcard
 * that covers exactly one label and never a public suffix.
 */
export function validateAllowedHostEntry(rawEntry: string): string | null {
  const entry = normalizeHost(rawEntry);
  if (!entry) return "allowed_hosts entries must not be empty";
  if (entry === "*") return "allowed_hosts must not contain bare '*' (declare specific hosts)";
  if (/[/:@?#\s]/.test(entry) || entry.includes("://")) {
    return `allowed_hosts entry '${rawEntry}' must be a hostname only (no scheme, port, path, or userinfo)`;
  }
  const wildcard = entry.startsWith("*.");
  const host = wildcard ? entry.slice(2) : entry;
  if (host.includes("*")) return `allowed_hosts entry '${rawEntry}' has a misplaced wildcard`;
  if (isIpLiteral(host) || /^[\d.]+$/.test(host)) {
    return `allowed_hosts entry '${rawEntry}' is an IP literal; declare a hostname instead`;
  }
  if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(host)) {
    return `allowed_hosts entry '${rawEntry}' is not a valid hostname`;
  }
  if (isPrivateOrLoopbackHost(host)) {
    return `allowed_hosts entry '${rawEntry}' is a private/loopback/internal host`;
  }
  if (wildcard) {
    const labels = host.split(".");
    if (labels.length < 2 || PUBLIC_SUFFIX_WILDCARDS.has(host)) {
      return `allowed_hosts entry '${rawEntry}' wildcards a public suffix; use a registrable domain (e.g. '*.example.com')`;
    }
  }
  return null;
}

export function validateAllowedHosts(entries: Iterable<string>): string[] {
  const errors: string[] = [];
  const seen = new Set<string>();
  for (const raw of entries) {
    const entry = normalizeHost(raw);
    if (seen.has(entry)) {
      errors.push(`allowed_hosts contains duplicate entry '${raw}'`);
      continue;
    }
    seen.add(entry);
    const err = validateAllowedHostEntry(raw);
    if (err) errors.push(err);
  }
  return errors;
}

/** Single-label wildcard matcher with dot-boundary safety. */
export function hostMatchesAllowed(hostRaw: string, allowedHosts: Iterable<string>): boolean {
  const host = normalizeHost(hostRaw);
  if (!host || isPrivateOrLoopbackHost(host)) return false;
  for (const rawPattern of allowedHosts) {
    const pattern = normalizeHost(rawPattern);
    if (validateAllowedHostEntry(pattern) !== null) continue;
    if (pattern === host) return true;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      if (host.endsWith(`.${suffix}`)) {
        const label = host.slice(0, host.length - suffix.length - 1);
        if (label.length > 0 && !label.includes(".")) return true;
      }
    }
  }
  return false;
}

/**
 * Validate a public HTTPS URL (archive/repository): https only, no embedded
 * credentials, no private/loopback/link-local/CGNAT/ULA host in any encoding.
 * Returns an error string, or null when valid. DNS-to-private cannot be
 * checked without resolution; the runtime/CE must re-check after resolving.
 */
export function validatePublicHttpsUrl(rawUrl: string, what = "URL"): string | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return `${what} '${rawUrl}' is not a valid URL`;
  }
  if (parsed.protocol !== "https:") {
    return `${what} must use https (got '${parsed.protocol.replace(":", "")}')`;
  }
  if (parsed.username || parsed.password) {
    return `${what} must not embed credentials (user:pass@host)`;
  }
  const host = normalizeHost(parsed.hostname);
  if (!host) return `${what} has no host`;
  if (isPrivateOrLoopbackHost(host)) {
    return `${what} host '${host}' is private/loopback/link-local and is not allowed`;
  }
  if (host === "example.com" || host === "example.org" || host.endsWith(".example")) {
    return `${what} host '${host}' is a placeholder example host`;
  }
  return null;
}

export class NetworkSandbox {
  private readonly allowedHosts: string[];

  constructor(allowedHosts: Iterable<string>) {
    this.allowedHosts = Array.from(allowedHosts, (h) => normalizeHost(h)).filter(Boolean);
    const errors = validateAllowedHosts(this.allowedHosts);
    if (errors.length > 0) {
      throw new NetworkSandboxError(this.allowedHosts.join(","), errors.join("; "));
    }
  }

  assertAllowed(url: string): void {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new NetworkSandboxError(url, `Blocked malformed outbound URL '${url}'`);
    }
    const host = normalizeHost(parsed.hostname);
    if (parsed.protocol !== "https:") {
      throw new NetworkSandboxError(
        host,
        `Blocked non-https outbound request to '${host}' (scheme '${parsed.protocol.replace(":", "")}'); only https to allowed_hosts is permitted`,
      );
    }
    if (parsed.username || parsed.password) {
      throw new NetworkSandboxError(host, `Blocked outbound URL with embedded credentials for '${host}'`);
    }
    if (!hostMatchesAllowed(host, this.allowedHosts)) {
      throw new NetworkSandboxError(host);
    }
  }

  /**
   * Fetch wrapper that never follows redirects blindly: every redirect hop is
   * re-validated against allowed_hosts and the https rule, with a hop cap.
   */
  wrapFetch(
    fetchImpl: typeof globalThis.fetch = globalThis.fetch,
    options: { maxRedirects?: number } = {},
  ): typeof globalThis.fetch {
    const maxRedirects = options.maxRedirects ?? 5;
    return async (input, init) => {
      let targetUrl =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      for (let hop = 0; ; hop += 1) {
        this.assertAllowed(targetUrl);
        const response = await fetchImpl(targetUrl, { ...init, redirect: "manual" });
        const location = response.headers?.get?.("location");
        if (![301, 302, 303, 307, 308].includes(response.status) || !location) {
          return response;
        }
        if (hop >= maxRedirects) {
          throw new NetworkSandboxError(
            normalizeHost(new URL(targetUrl).hostname),
            `Blocked outbound request: redirect cap (${maxRedirects}) exceeded`,
          );
        }
        targetUrl = new URL(location, targetUrl).toString();
        // Loop re-validates scheme + host for the redirect target.
      }
    };
  }
}
