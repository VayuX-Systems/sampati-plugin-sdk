# Developer & Maintainer Guide — Sampati Plugin Marketplace

**55+ verified plugins** — the official plugins maintained in the [Sampati-Plugins](https://github.com/Sampati-Plugins) organisation. Plugins published outside that organisation are unverified until maintainer review. "Verified" means official and maintained by VayuX Systems; it does not mean every plugin has been tested against a live vendor account. This guide is for publishing a plugin of your own to the marketplace; a community submission is unverified until maintainer review marks an exact version verified in its listing.

We keep plugin submission **fast and friction-free** so community developers don't get stuck on boilerplate, while enforcing **commit SHA + SemVer + SHA-256 pinning** so VayuX Systems and end-users stay protected.

> **Registry status (verified 2027-01-01):** `@sampati/sdk` is not yet published on npm and `sampati-sdk` is not yet published on crates.io. Until the first registry publish, build the CLI from this repository (`npm ci && npm run build`, then `node packages/js-sdk/dist/cli.js <command>`) and read every `npx @sampati/sdk` command below as that local CLI. The first publish goes through `.github/workflows/release.yml`: tag pushes and default dispatches are dry-run only; a maintainer dispatch with `dry_run` turned off publishes to npm with provenance and to crates.io.

---

## Part 1: For Plugin Developers (5-Minute Submission)

### Step 1: Build & Test Your Plugin Locally

```bash
# 1. Scaffold your plugin
npx @sampati/sdk init platform "My Platform"
# or: npx @sampati/sdk init compliance "My Framework"

# 2. Build (TypeScript / Rust / YAML) and run local security + schema audit
cd sampati-plugin-my-platform
npm run build
npx @sampati/sdk validate .
npx @sampati/sdk marketplace audit .
```

`marketplace audit` checks your plugin locally before you submit — catching missing schema fields, accidental secrets, `postinstall`/`preinstall` scripts, `eval()`, `child_process`, or unredacted environment reads.

### Step 2: Commit, Push & Upload a Release Tarball

Push your clean commit to your public GitHub repository and create a release tarball matching your `manifest.yaml` `version`:

```bash
git add -A && git commit -m "chore: release v0.1.0" && git push origin main
```

### Step 3: Generate Your Marketplace Listing in One Command

Run `marketplace submit` from your plugin directory pointing at your fork/checkout of `sampati-sdk`:

```bash
npx @sampati/sdk marketplace submit . \
  --repo https://github.com/YOUR_ORG/sampati-plugin-my-platform \
  --out /path/to/sampati-sdk/marketplace
```

What this single command automatically does for you:
- Reads `manifest.yaml` (`plugin_id`, `version`, `permissions`, `provides_evidence_types` / `framework`).
- Reads your exact 40-char `git rev-parse HEAD` as `commit_sha`.
- Builds `<plugin_id>-v<version>.tgz` and computes exact `artifact_sha256` & `manifest_sha256`.
- Writes `/path/to/sampati-sdk/marketplace/plugins/<plugin_id>/listing.json` with `status: "pending"`.

Upload the generated `.tgz` as the asset on your GitHub Release (`archive_url`), then open a PR to `VayuX-Systems/sampati-plugin-sdk` touching **only** `marketplace/plugins/<plugin_id>/listing.json` (signed with `git commit -s`).

> **Zero merge conflicts:** You do **not** have to edit or regenerate `marketplace/registry.json` in your PR — maintainers rebuild the index on merge.

### Step 4: Updating Later Versions

Whenever you ship a new version (`0.2.0`, etc.), simply re-run `sampati-sdk marketplace submit` for the new commit and open a PR appending the new version entry. Leave prior verified versions intact! Once merged, `pending` updates are discoverable as **Unverified** (with warning) until maintainers finish diff review and mark `verified`.

---

## Part 2: For Maintainers (Verification & Revocation Runbook)

### Fast Verification Workflow

1. **Automated CI & Local Validation Gate (`.github/workflows/ci.yml`, `.github/workflows/marketplace-verify.yml`):**
   - Pull requests and pushes to `main` automatically run `ci.yml` (including strict marketplace validation), and **Marketplace Verification** can also be run manually (`Run workflow`, or locally with `node packages/js-sdk/dist/cli.js marketplace validate --strict`) to verify schema conformance, 40-char `commit_sha`, HTTPS URLs, and SHA-256 hex length.
2. **Pull PR & Audit Locally (Never Trust Bare PR Metadata):**

   ```bash
   # Download release tarball into /tmp, verify archive + manifest SHA-256, and run static scanner:
   curl -fsSL "<archive_url>" -o /tmp/candidate.tgz
   sha256sum /tmp/candidate.tgz   # Must match artifact_sha256 identically

   mkdir /tmp/audit-pkg && tar -xzf /tmp/candidate.tgz -C /tmp/audit-pkg
   node packages/js-sdk/dist/cli.js marketplace audit /tmp/audit-pkg/*
   ```

3. **Diff Against Upstream Repository at `commit_sha`:**

   ```bash
   git clone <repository> /tmp/upstream-src
   cd /tmp/upstream-src
   git checkout --detach <commit_sha>
   diff -rq /tmp/upstream-src /tmp/audit-pkg/*   # Exclude node_modules/.git
   ```

   Look specifically for:
   - Unexpected outbound URLs, telemetry, or webhook exfiltration
   - Bypass of `context.sanitize()` or logging raw `context.secrets`
   - `package.json` lifecycle scripts or obfuscated `.js` files
   - Accurate read-only `permissions` and license compatibility

   For updating an already-verified plugin, simply inspect `git diff <old_commit_sha>..<new_commit_sha>`!

4. **Approve Verified Release OR Allow Community Listing:**
   - **To mark Verified:** Edit `marketplace/plugins/<plugin_id>/listing.json` -> set the reviewed version's `verification.status` to `"verified"`, fill `reviewed_by`, `reviewed_at` (ISO 8601), and `latest_verified_version`.
   - **To accept as Unverified early:** Leave `status: "pending"` and `latest_verified_version: null` (or prior verified version).
   - Rebuild the catalog index & verify strict parity:

   ```bash
   node packages/js-sdk/dist/cli.js marketplace build
   node packages/js-sdk/dist/cli.js marketplace validate --strict
   ```

### Emergency Revocation (`status: "revoked"`)

If an issue is discovered after acceptance, mark that version `"revoked"` (and reset `latest_verified_version` if needed), run `marketplace build`, and open an expedited PR into `main` so CI/DCO validates the revocation. Sampati CE refuses installation of revoked versions and immediately shows a red warning alert on instances already running that `(plugin_id, version)`.
