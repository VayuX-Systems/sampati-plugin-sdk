# Verified Publisher Identity Policy

Marketplace badges rely on **maintainer-controlled** verification fields — authors can never self-certify verified status.

## Rules Enforced by Validator

1. `verification.status: "verified"` requires non-empty `reviewed_by` and ISO-8601 `reviewed_at`.
2. Self-claimed values (`self`, `author`, `me`, `owner`, `publisher`, `admin`, `pending`, `tbd`, `none`, `n/a`) or values matching `author.name` are **rejected**.
3. `latest_verified_version` must point to an active `verified` entry (never `pending` or `revoked`).
4. Artifact signing key binding (`key_fingerprint_sha256` → `publisher_id`) is currently a **library prototype** (see [plugin-signing-design.md](plugin-signing-design.md)) and is not yet enforced by the marketplace registry or CE installer.

## Maintainer Review Steps

1. Confirm publisher domain/org ownership.
2. Audit the release tarball bytes against `commit_sha` and `artifact_sha256`.
3. Verify SPDX license, read-only permissions, and absence of secret leaks.
4. Set `status: "verified"`, `reviewed_by`, `reviewed_at`, and `notes` in `listing.json`, then rebuild `registry.json`.
