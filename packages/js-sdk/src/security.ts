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

export type HostCategory =
  | "public"
  | "loopback"
  | "private"
  | "cgnat"
  | "link_local"
  | "ula"
  | "multicast"
  | "reserved"
  | "unspecified"
  | "internal_name"
  | "invalid";

const INTERNAL_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".home",
  ".corp",
  ".lan",
  ".home.arpa",
  ".example",
  ".invalid",
  ".test",
];

function parseInetAtonPart(part: string): number | null {
  if (/^0x[0-9a-f]+$/.test(part)) return parseInt(part, 16);
  if (/^0[0-7]+$/.test(part)) return parseInt(part, 8);
  if (/^(0|[1-9][0-9]*)$/.test(part)) return parseInt(part, 10);
  return null;
}

/**
 * Parse an IPv4 address in any inet_aton form: dotted quad, short forms
 * (127.1, 169.254.1), a single integer, and hex/octal parts (0x7f000001,
 * 017700000001, 0x7f.1). Returns the four octets, "invalid" when the host
 * looks numeric but does not parse, or null when it is not numeric at all.
 */
function parseIpv4Loose(host: string): number[] | "invalid" | null {
  const parts = host.split(".");
  if (parts.length > 4) return null;
  const values: number[] = [];
  for (const part of parts) {
    const value = parseInetAtonPart(part);
    if (value === null) return null;
    values.push(value);
  }
  const last = values[values.length - 1];
  const head = values.slice(0, -1);
  if (head.some((value) => value > 255)) return "invalid";
  const tailBytes = 4 - head.length;
  if (last >= 256 ** tailBytes) return "invalid";
  const octets = [...head];
  for (let i = tailBytes - 1; i >= 0; i -= 1) {
    octets.push(Math.floor(last / 256 ** i) % 256);
  }
  return octets;
}

function classifyIpv4(octets: number[]): HostCategory {
  const [a, b, c] = octets;
  if (a === 0 && b === 0 && c === 0 && octets[3] === 0) return "unspecified";
  if (a === 0) return "reserved";
  if (a === 127) return "loopback";
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
    return "private";
  }
  if (a === 100 && b >= 64 && b <= 127) return "cgnat";
  if (a === 169 && b === 254) return "link_local";
  if (a >= 224 && a <= 239) return "multicast";
  if (
    a >= 240 ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 192 && b === 31 && c === 196) ||
    (a === 192 && b === 52 && c === 193) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 175 && c === 48)
  ) {
    return "reserved";
  }
  return "public";
}

function parseIpv6Groups(host: string): number[] | null {
  let rest = host;
  let embedded: number[] | null = null;
  const lastColon = rest.lastIndexOf(":");
  const tail = rest.slice(lastColon + 1);
  if (tail.includes(".")) {
    const parsed = parseIpv4Loose(tail);
    if (parsed === null || parsed === "invalid") return null;
    embedded = parsed;
    rest = rest.slice(0, lastColon + 1) + "0:0";
  }
  const halves = rest.split("::");
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const groups: number[] = [];
    for (const part of side.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(parseInt(part, 16));
    }
    return groups;
  };
  const left = parseSide(halves[0]);
  if (left === null) return null;
  let groups: number[];
  if (halves.length === 2) {
    const right = parseSide(halves[1]);
    if (right === null || left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  if (embedded) {
    groups[6] = embedded[0] * 256 + embedded[1];
    groups[7] = embedded[2] * 256 + embedded[3];
  }
  return groups;
}

function classifyIpv6(groups: number[]): HostCategory {
  const embeddedIpv4 = (): HostCategory =>
    classifyIpv4([groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255]);
  if (groups.every((group) => group === 0)) return "unspecified";
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) {
    return "loopback";
  }
  // IPv4-mapped ::ffff:a.b.c.d and NAT64 64:ff9b::a.b.c.d carry an IPv4
  // address in the last 32 bits; classify that address.
  if (
    groups.slice(0, 5).every((group) => group === 0) &&
    groups[5] === 0xffff
  ) {
    return embeddedIpv4();
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0) {
    if (groups.slice(2, 6).every((group) => group === 0)) return embeddedIpv4();
    return "reserved";
  }
  if ((groups[0] & 0xfe00) === 0xfc00) return "ula";
  if ((groups[0] & 0xffc0) === 0xfe80) return "link_local";
  if ((groups[0] & 0xff00) === 0xff00) return "multicast";
  if (
    (groups[0] === 0x2001 && groups[1] === 0x0db8) ||
    (groups[0] === 0x2001 && groups[1] === 0x0000) ||
    (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) ||
    groups[0] === 0x2002
  ) {
    return "reserved";
  }
  return "public";
}

/**
 * The single shared host classifier. Every caller that accepts a host or a
 * URL (allowed_hosts, archive/repository/homepage URLs, fetch helpers) goes
 * through this, in both SDKs, with shared fixtures proving the same table.
 * Only "public" is acceptable for outbound or marketplace URLs.
 */
export function classifyHost(rawHost: string): HostCategory {
  const host = normalizeHost(rawHost).replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host || /[\s/@?#\\]/.test(host)) return "invalid";
  if (host.includes("%")) return "invalid"; // zone IDs and encoded forms
  if (host.includes(":")) {
    const groups = parseIpv6Groups(host);
    return groups === null ? "invalid" : classifyIpv6(groups);
  }
  const ipv4 = parseIpv4Loose(host);
  if (ipv4 === "invalid") return "invalid";
  if (ipv4 !== null) return classifyIpv4(ipv4);
  if (
    host === "localhost" ||
    host === "metadata.google.internal" ||
    host === "metadata.google" ||
    host === "instance-data" ||
    INTERNAL_SUFFIXES.some((suffix) => host.endsWith(suffix))
  ) {
    return "internal_name";
  }
  if (!host.includes(".")) return "internal_name";
  if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(host)) {
    return "invalid";
  }
  return "public";
}

/** True for every non-public host: loopback, private, CGNAT, link-local,
 * ULA, multicast, reserved, unspecified, internal names and invalid forms. */
export function isPrivateOrLoopbackHost(rawHost: string): boolean {
  return classifyHost(rawHost) !== "public";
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
 * Validate a public HTTPS URL (archive/repository/homepage): https only, no
 * embedded credentials, and the host must classify as public in every
 * encoding (short/integer/hex/octal IPv4, IPv4-mapped IPv6, internal
 * suffixes, cloud metadata names). Returns an error string, or null when
 * valid.
 *
 * This offline check does not resolve DNS, so it cannot see a public name
 * that resolves to a private address. Use
 * `validatePublicHttpsUrlResolved` (or the resolver option on
 * `NetworkSandbox.wrapFetch`) at fetch/submit time where resolution is
 * possible. Even then there is a time-of-check/time-of-use gap unless the
 * runtime pins the validated address; this SDK does not claim otherwise.
 */
export function validatePublicHttpsUrl(rawUrl: string, what = "URL"): string | null {
  if (
    /[\s\\]/.test(rawUrl) ||
    [...rawUrl].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)
  ) {
    return `${what} '${rawUrl}' is not a valid URL`;
  }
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
  const category = classifyHost(host);
  if (category !== "public") {
    return `${what} host '${host}' is ${category} and is not allowed`;
  }
  if (host === "example.com" || host === "example.org") {
    return `${what} host '${host}' is a placeholder example host`;
  }
  return null;
}

/**
 * `validatePublicHttpsUrl` plus a DNS-to-private check through an injected
 * resolver (so unit tests never do real DNS lookups). Every resolved
 * address must classify as public; an empty answer fails closed.
 */
export async function validatePublicHttpsUrlResolved(
  rawUrl: string,
  resolveHost: (host: string) => Promise<string[]>,
  what = "URL",
): Promise<string | null> {
  const offline = validatePublicHttpsUrl(rawUrl, what);
  if (offline !== null) return offline;
  const host = normalizeHost(new URL(rawUrl).hostname);
  let addresses: string[];
  try {
    addresses = await resolveHost(host);
  } catch {
    return `${what} host '${host}' could not be resolved`;
  }
  if (addresses.length === 0) {
    return `${what} host '${host}' resolved to no addresses`;
  }
  for (const address of addresses) {
    const category = classifyHost(address);
    if (category !== "public") {
      return `${what} host '${host}' resolves to a ${category} address and is not allowed`;
    }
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
    options: {
      maxRedirects?: number;
      resolveHost?: (host: string) => Promise<string[]>;
    } = {},
  ): typeof globalThis.fetch {
    const maxRedirects = options.maxRedirects ?? 5;
    return async (input, init) => {
      let targetUrl =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      for (let hop = 0; ; hop += 1) {
        this.assertAllowed(targetUrl);
        if (options.resolveHost) {
          const problem = await validatePublicHttpsUrlResolved(
            targetUrl,
            options.resolveHost,
            "outbound URL",
          );
          if (problem !== null) {
            throw new NetworkSandboxError(
              normalizeHost(new URL(targetUrl).hostname),
              `Blocked outbound request: ${problem}`,
            );
          }
        }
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
