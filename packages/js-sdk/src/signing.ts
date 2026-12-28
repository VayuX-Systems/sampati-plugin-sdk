import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";

export interface SigningKeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyFingerprintSha256: string;
}

export interface ArtifactSignature {
  algorithm: "ed25519";
  key_fingerprint_sha256: string;
  artifact_sha256: string;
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

export function signArtifact(input: {
  artifactBytes: Buffer;
  privateKeyPem: string;
  publicKeyPem: string;
  publisherId: string;
  signedAt?: string;
}): ArtifactSignature {
  const artifactSha256 = createHash("sha256").update(input.artifactBytes).digest("hex");
  const keyFingerprintSha256 = createHash("sha256").update(input.publicKeyPem).digest("hex");
  const signedAt = input.signedAt ?? new Date().toISOString();
  const canonicalPayload = Buffer.from(
    JSON.stringify({
      algorithm: "ed25519",
      artifact_sha256: artifactSha256,
      publisher_id: input.publisherId,
      signed_at: signedAt,
    }),
    "utf8",
  );
  const sig = sign(null, canonicalPayload, input.privateKeyPem);
  return {
    algorithm: "ed25519",
    key_fingerprint_sha256: keyFingerprintSha256,
    artifact_sha256: artifactSha256,
    signature_base64: sig.toString("base64"),
    signed_at: signedAt,
    publisher_id: input.publisherId,
  };
}

export interface SignatureVerifyResult {
  verified: boolean;
  status: "signed-verified" | "unsigned" | "invalid-signature" | "revoked-key" | "hash-mismatch";
  reason: string;
}

export function verifyArtifactSignature(input: {
  artifactBytes: Buffer;
  signature: ArtifactSignature | null;
  trustedPublicKeyPem: string;
  revokedKeyFingerprints?: string[];
}): SignatureVerifyResult {
  if (!input.signature) {
    return {
      verified: false,
      status: "unsigned",
      reason: "Artifact has no attached provenance signature.",
    };
  }
  const actualHash = createHash("sha256").update(input.artifactBytes).digest("hex");
  if (actualHash !== input.signature.artifact_sha256) {
    return {
      verified: false,
      status: "hash-mismatch",
      reason: `Artifact SHA-256 mismatch (expected ${input.signature.artifact_sha256}, got ${actualHash}).`,
    };
  }
  const trustedFingerprint = createHash("sha256").update(input.trustedPublicKeyPem).digest("hex");
  if (input.revokedKeyFingerprints?.includes(input.signature.key_fingerprint_sha256)) {
    return {
      verified: false,
      status: "revoked-key",
      reason: `Signing key ${input.signature.key_fingerprint_sha256.slice(0, 12)} has been revoked.`,
    };
  }
  if (trustedFingerprint !== input.signature.key_fingerprint_sha256) {
    return {
      verified: false,
      status: "invalid-signature",
      reason: "Signature key fingerprint does not match trusted publisher key.",
    };
  }
  const canonicalPayload = Buffer.from(
    JSON.stringify({
      algorithm: input.signature.algorithm,
      artifact_sha256: input.signature.artifact_sha256,
      publisher_id: input.signature.publisher_id,
      signed_at: input.signature.signed_at,
    }),
    "utf8",
  );
  const ok = verify(
    null,
    canonicalPayload,
    input.trustedPublicKeyPem,
    Buffer.from(input.signature.signature_base64, "base64"),
  );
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
    reason: `Signature verified for publisher '${input.signature.publisher_id}'.`,
  };
}
