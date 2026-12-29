import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";

export interface SigningKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyFingerprintSha256: string;
}

/**
 * Detached signature metadata (format_version "1"), bound to the exact
 * plugin_id + version + artifact SHA-256. Legacy signatures without this
 * binding are rejected on verify and must be re-signed: accepting them
 * would keep the cross-plugin replay hole open.
 * Signing proves origin + integrity only, never safety or verified-review
 * status (that is the marketplace maintainer-review claim).
 */
export interface ArtifactSignature {
  format_version: "1";
  plugin_id: string;
  version: string;
  algorithm: "ed25519";
  /** SHA-256 fingerprint of the signer public key (also key_fingerprint_sha256). */
  key_id: string;
  key_fingerprint_sha256: string;
  artifact_sha256: string;
  /** Alias of artifact_sha256, as named in the signature schema. */
  sha256: string;
  signature_base64: string;
  signed_at: string;
  publisher_id: string;
}

export function generateSigningKeyPair(): SigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const keyFingerprintSha256 = createHash("sha256").update(publicKeyPem).digest("hex");
  return { publicKeyPem, privateKeyPem, keyFingerprintSha256 };
}

/** Canonical, domain-separated payload. Sign and verify must build identical bytes. */
export function signaturePayload(fields: {
  pluginId: string;
  version: string;
  artifactSha256: string;
  keyId: string;
  publisherId: string;
  signedAt: string;
}): Buffer {
  return Buffer.from(
    [
      "sampati-plugin-signature-v1",
      `plugin_id:${fields.pluginId}`,
      `version:${fields.version}`,
      `sha256:${fields.artifactSha256}`,
      `key_id:${fields.keyId}`,
      `publisher_id:${fields.publisherId}`,
      `signed_at:${fields.signedAt}`,
    ].join("\n"),
    "utf8",
  );
}

export function signArtifact(input: {
  artifactBytes: Buffer;
  privateKeyPem: string;
  publicKeyPem: string;
  publisherId: string;
  pluginId: string;
  version: string;
  signedAt?: string;
}): ArtifactSignature {
  if (!input.pluginId?.trim()) throw new Error("signArtifact requires pluginId");
  if (!input.version?.trim()) throw new Error("signArtifact requires version");
  const artifactSha256 = createHash("sha256").update(input.artifactBytes).digest("hex");
  const keyFingerprintSha256 = createHash("sha256").update(input.publicKeyPem).digest("hex");
  const signedAt = input.signedAt ?? new Date().toISOString();
  const payload = signaturePayload({
    pluginId: input.pluginId,
    version: input.version,
    artifactSha256,
    keyId: keyFingerprintSha256,
    publisherId: input.publisherId,
    signedAt,
  });
  let sig: Buffer;
  try {
    sig = sign(null, payload, input.privateKeyPem);
  } catch {
    throw new Error("Failed to sign artifact: invalid Ed25519 private key");
  }
  return {
    format_version: "1",
    plugin_id: input.pluginId,
    version: input.version,
    algorithm: "ed25519",
    key_id: keyFingerprintSha256,
    key_fingerprint_sha256: keyFingerprintSha256,
    artifact_sha256: artifactSha256,
    sha256: artifactSha256,
    signature_base64: sig.toString("base64"),
    signed_at: signedAt,
    publisher_id: input.publisherId,
  };
}

export interface SignatureVerifyResult {
  verified: boolean;
  status:
    | "signed-verified"
    | "unsigned"
    | "invalid-signature"
    | "revoked-key"
    | "revoked-signature"
    | "hash-mismatch"
    | "plugin-mismatch"
    | "version-mismatch"
    | "legacy-signature"
    | "malformed";
  reason: string;
}

export interface RevocationList {
  revoked_key_ids?: string[];
  revoked_key_fingerprints?: string[];
  /** SHA-256 hex of the signature bytes (or of signature_base64) to revoke. */
  revoked_signature_sha256?: string[];
}

function malformed(reason: string): SignatureVerifyResult {
  return { verified: false, status: "malformed", reason };
}

/** Structural validation mirroring schemas/plugin-signature.v1.schema.json. */
export function validateSignatureMetadata(sig: unknown): string | null {
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
    return "signature metadata must be a JSON object";
  }
  const s = sig as Record<string, unknown>;
  if (s.format_version === undefined || s.plugin_id === undefined || s.version === undefined) {
    return "legacy unbound signature (missing format_version/plugin_id/version); re-sign with the current SDK";
  }
  if (s.format_version !== "1") return `unsupported signature format_version '${String(s.format_version)}'`;
  for (const field of ["plugin_id", "version", "publisher_id", "signed_at"]) {
    if (typeof s[field] !== "string" || !(s[field] as string).trim()) {
      return `signature metadata missing required field '${field}'`;
    }
  }
  if (s.algorithm !== "ed25519") return `unsupported signature algorithm '${String(s.algorithm)}'`;
  const keyId = (s.key_id ?? s.key_fingerprint_sha256) as unknown;
  if (typeof keyId !== "string" || !/^[0-9a-f]{64}$/.test(keyId)) {
    return "signature metadata key_id must be a 64-char lowercase hex SHA-256 fingerprint";
  }
  const sha = (s.artifact_sha256 ?? s.sha256) as unknown;
  if (typeof sha !== "string" || !/^[0-9a-f]{64}$/.test(sha)) {
    return "signature metadata artifact_sha256 must be 64-char lowercase hex";
  }
  const signature = (s.signature_base64 ?? s.signature) as unknown;
  if (typeof signature !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(signature)) {
    return "signature metadata signature_base64 is not valid base64";
  }
  if (Buffer.from(signature, "base64").length !== 64) {
    return "Ed25519 signature must decode to 64 bytes";
  }
  if (Number.isNaN(Date.parse(s.signed_at as string))) {
    return "signature metadata signed_at must be an ISO-8601 timestamp";
  }
  return null;
}

export function verifyArtifactSignature(input: {
  artifactBytes: Buffer;
  signature: ArtifactSignature | Record<string, unknown> | null;
  trustedPublicKeyPem: string;
  /** Expected identity of the artifact being verified (required to stop replay). */
  pluginId: string;
  version: string;
  revokedKeyFingerprints?: string[];
  revocationList?: RevocationList;
}): SignatureVerifyResult {
  try {
    if (!input.signature) {
      return {
        verified: false,
        status: "unsigned",
        reason: "Artifact has no attached provenance signature.",
      };
    }
    const structural = validateSignatureMetadata(input.signature);
    if (structural) {
      return structural.startsWith("legacy")
        ? { verified: false, status: "legacy-signature", reason: structural }
        : malformed(structural);
    }
    const sig = input.signature as ArtifactSignature;
    const keyId = sig.key_id ?? sig.key_fingerprint_sha256;
    const artifactSha = sig.artifact_sha256 ?? sig.sha256;
    const signatureB64 =
      sig.signature_base64 ?? (sig as unknown as Record<string, unknown>).signature as string ?? "";

    if (sig.plugin_id !== input.pluginId) {
      return {
        verified: false,
        status: "plugin-mismatch",
        reason: `Signature was made for plugin '${sig.plugin_id}', not '${input.pluginId}' (replay rejected).`,
      };
    }
    if (sig.version !== input.version) {
      return {
        verified: false,
        status: "version-mismatch",
        reason: `Signature was made for version '${sig.version}', not '${input.version}' (replay rejected).`,
      };
    }
    const actualHash = createHash("sha256").update(input.artifactBytes).digest("hex");
    if (actualHash !== artifactSha) {
      return {
        verified: false,
        status: "hash-mismatch",
        reason: `Artifact SHA-256 mismatch (expected ${artifactSha}, got ${actualHash}).`,
      };
    }
    const revokedKeys = new Set([
      ...(input.revokedKeyFingerprints ?? []),
      ...(input.revocationList?.revoked_key_ids ?? []),
      ...(input.revocationList?.revoked_key_fingerprints ?? []),
    ]);
    if (revokedKeys.has(keyId)) {
      return {
        verified: false,
        status: "revoked-key",
        reason: `Signing key ${keyId.slice(0, 12)} has been revoked.`,
      };
    }
    const sigBytes = Buffer.from(signatureB64, "base64");
    const sigHash = createHash("sha256").update(sigBytes).digest("hex");
    const sigB64Hash = createHash("sha256").update(signatureB64).digest("hex");
    const revokedSigs = new Set(input.revocationList?.revoked_signature_sha256 ?? []);
    if (revokedSigs.has(sigHash) || revokedSigs.has(sigB64Hash)) {
      return {
        verified: false,
        status: "revoked-signature",
        reason: "This signature has been revoked.",
      };
    }
    let trustedFingerprint: string;
    try {
      trustedFingerprint = createHash("sha256").update(input.trustedPublicKeyPem).digest("hex");
    } catch {
      return malformed("Trusted public key could not be read.");
    }
    if (trustedFingerprint !== keyId) {
      return {
        verified: false,
        status: "invalid-signature",
        reason: "Signature key fingerprint does not match trusted publisher key.",
      };
    }
    const payload = signaturePayload({
      pluginId: sig.plugin_id,
      version: sig.version,
      artifactSha256: artifactSha,
      keyId,
      publisherId: sig.publisher_id,
      signedAt: sig.signed_at,
    });
    let ok = false;
    try {
      ok = verify(null, payload, input.trustedPublicKeyPem, sigBytes);
    } catch {
      return malformed("Signature verification failed: malformed key or signature.");
    }
    if (!ok) {
      return {
        verified: false,
        status: "invalid-signature",
        reason: "Ed25519 signature verification failed.",
      };
    }
    return {
      verified: true,
      status: "signed-verified",
      reason: `Signature verified for plugin '${sig.plugin_id}' v${sig.version} (publisher '${sig.publisher_id}').`,
    };
  } catch {
    // Malformed input must produce a clean result, never an uncaught throw.
    return malformed("Signature verification failed: malformed input.");
  }
}

/**
 * Parse a revocation list file's contents. Throws a clean Error when the
 * configured list is malformed, so callers fail closed instead of skipping
 * revocation checks.
 */
export function parseRevocationList(raw: string): RevocationList {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Revocation list is not valid JSON; refusing to verify (fail closed).");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Revocation list must be a JSON object; refusing to verify (fail closed).");
  }
  const obj = parsed as Record<string, unknown>;
  const out: RevocationList = {};
  for (const key of [
    "revoked_key_ids",
    "revoked_key_fingerprints",
    "revoked_signature_sha256",
  ] as const) {
    const value = obj[key];
    if (value === undefined) continue;
    if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
      throw new Error(`Revocation list '${key}' must be an array of strings (fail closed).`);
    }
    out[key] = value as string[];
  }
  return out;
}
