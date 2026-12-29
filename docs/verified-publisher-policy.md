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

## Named maintainers and fail-closed validation

- `marketplace/maintainers.json` lists **named** maintainers only
  (currently PragneshKumar S. Singh and Abhaykumar Patel). Generic strings
  such as "maintainer-team" or "VayuX Systems Maintainers" are rejected by
  the validator and can never verify a listing.
- The allowlist is bundled into the published `@sampati/sdk` package
  (`dist/maintainers.json`, copied at build time; the build fails if the
  source is missing/malformed). If the bundled allowlist cannot be loaded,
  validation of a verified claim **fails closed**. Passing
  `options.maintainers` explicitly means you vouch for that list; an empty
  list verifies nobody.
- **Self-review rule:** a maintainer may not be the sole verifier of their
  own plugin/listing; a second allowlisted reviewer is required. The
  validator enforces reviewer != author name.
- **Separate-PR rule:** a pull request that adds a listing may not also add
  its reviewer to the allowlist. Allowlist changes land separately and
  require maintainer review (CODEOWNERS covers `marketplace/`).
- The Rust crate embeds the same `marketplace/maintainers.json` at compile
  time; rotating maintainers requires a new crate release until a
  runtime-loaded allowlist is designed.
- Listings previously "verified" by a generic string were downgraded to
  `pending` rather than inventing a named review that is not on record.
