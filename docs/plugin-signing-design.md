# Plugin Signing & Provenance Verification Design

> **Status note:** `packages/js-sdk/src/signing.ts` is currently a **library prototype**. Detached Ed25519 signatures are **not yet** wired into `marketplace-listing.v1.schema.json`, CLI `sign`/`verify` commands, or CE install-time enforcement. Today, marketplace integrity relies on exact 40-char `commit_sha` pinning and SHA-256 checksums.

This design extends SHA-256 commit pinning with cryptographic **Ed25519** artifact signing (`packages/js-sdk/src/signing.ts`).

## Signing Flow

1. Publisher generates an Ed25519 key pair (`generateSigningKeyPair()`).
2. On release, publisher signs the exact tarball SHA-256 + `publisher_id` + UTC timestamp (`signArtifact()`), producing a detached `ArtifactSignature` envelope.
3. Public key fingerprint (`key_fingerprint_sha256`) is registered in the publisher identity record (see [verified-publisher-policy.md](verified-publisher-policy.md)).

## Install-Time Verification States

| Status | Meaning | Installer Behavior |
|---|---|---|
| `signed-verified` | Valid Ed25519 signature matching trusted publisher key & SHA-256 | Allowed, shows verified badge |
| `unsigned` | No detached signature attached | Allowed with warning if SHA-256 matches listing |
| `hash-mismatch` | Tarball bytes differ from signed `artifact_sha256` | **Hard reject** |
| `invalid-signature` | Signature invalid or unknown key fingerprint | **Hard reject** |
| `revoked-key` | Key fingerprint listed in `revokedKeyFingerprints` | **Hard reject** + alert |

## Revocation & Key Rotation

- Compromised keys are appended to the registry's revoked fingerprint list; previously installed versions flag a security alert on sync.
- Publishers rotate keys by adding the new fingerprint before deprecating the old key; existing signed releases remain verifiable via archived historical public keys.

## Implemented: bound signatures, CLI, revocation

- `signArtifact()` / `verifyArtifactSignature()` bind the signed payload to
  `plugin_id`, `version`, artifact SHA-256, key ID, publisher, and timestamp
  with a domain-separation prefix (`sampati-plugin-signature-v1`).
  A signature for one plugin/version/archive does not verify for another.
- Legacy unbound signatures are rejected with a re-sign message.
- Metadata schema: `schemas/plugin-signature.v1.schema.json`.
- CLI: `sampati-sdk sign <archive> --plugin-id ... --version ... --private-key-file ... --public-key-file ...`
  and `sampati-sdk verify <archive> --signature ... --public-key-file ... --plugin-id ... --version ... [--revocations ...]`.
  Private keys are read from a file path or `SAMPATI_SIGNING_KEY_FILE`,
  never from argv and never printed.
- Revocation list JSON: `{ "revoked_key_ids": [...], "revoked_signature_sha256": [...] }`.
  A configured but unreadable/malformed revocation list fails closed.
  Update process: maintainers append compromised key IDs / signature hashes
  in a dedicated pull request and publish the updated list with the registry.
- Signing proves origin + integrity only. It does not prove a plugin is
  safe or maintainer-verified; verified status is the separate marketplace
  review claim.
- Rust parity: the Rust crate does not yet expose signing/verification;
  this is a recorded parity gap, not a silent divergence.
