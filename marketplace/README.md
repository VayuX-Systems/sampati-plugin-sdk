# Sampati Community Plugin Marketplace

The open catalog of **platform plugins** and **compliance plugins** built on [`sampati-sdk`](../README.md) (`@sampati/sdk` and `sampati-sdk`).

Sampati Community Edition fetches [`registry.json`](registry.json) to let teams discover **both maintainer-verified plugins and community-submitted unverified plugins** directly inside the Dashboard.

**55+ verified plugins** — the official plugins maintained in the [Sampati-Plugins](https://github.com/Sampati-Plugins) organisation. Plugins published outside that organisation are unverified until maintainer review. "Verified" means official and maintained by VayuX Systems; it does not mean every plugin has been tested against a live vendor account.

---

## How Trust, Commit Pinning & Liability Work

Community plugins live in their authors' own repositories and GitHub Releases so developers ship quickly without handing over ownership. To keep risk minimal while encouraging community contributions:

1. **Both Verified & Unverified Plugins Are Listed Cleanly:**
   - **Verified (`status: "verified"`):** Reviewed at the pinned `commit_sha` by Sampati maintainers and matched byte-for-byte against `artifact_sha256` & `manifest_sha256`.
   - **Unverified (`status: "pending"`):** Community submissions that pass automated schema + commit/SHA-256 checks are shown in the Dashboard **with a prominent warning**, displaying declared permissions, author repo link, exact commit SHA, and an explicit confirmation prompt before install.
   - **Revoked (`status: "revoked"`):** Refused by Sampati CE installer and flagged with a security alert if already installed.
2. **Immutable Version + Commit SHA Pinning (`version` + `commit_sha` + `SHA-256`):**
   - Authors pin **one exact `version`**, **40-char Git `commit_sha`**, and **SHA-256 digests**.
   - If an author's repo becomes malicious *after* the pinned commit, users on that version remain cryptographically locked to the audited `artifact_sha256`, and maintainers are completely insulated from unpinned upstream edits.
   - Whenever an author publishes a new release upstream, they open a quick PR bumping `version` + `commit_sha` + checksums so maintainers can re-verify that delta.
3. **Provided AS-IS (No Warranty / Minimal Risk):**
   - All community plugins (verified or unverified) remain licensed by their independent authors and are provided **AS-IS with zero warranty or liability by VayuX Systems LLP**. Verification checks commit-to-archive integrity and conducts a point-in-time code review — not continuous auditing or runtime SLA.

---

## Quick Links

- **Plugin Developers & Maintainers Guide:** [`PUBLISHING.md`](PUBLISHING.md)
- **Listing JSON Schema:** [`../schemas/marketplace-listing.v1.schema.json`](../schemas/marketplace-listing.v1.schema.json)
- **Live Index:** [`registry.json`](registry.json)
- **Submissions Directory:** `plugins/<plugin_id>/listing.json`
