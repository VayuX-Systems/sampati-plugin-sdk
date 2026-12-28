# Marketplace Submission & PR Checks

Submitting a plugin is one command:

```bash
sampati-sdk marketplace submit ./my-plugin \
  --repo https://github.com/YOUR_ORG/sampati-plugin-my-tool \
  --out ./marketplace
```

## Automated PR Check Gate

Every marketplace submission PR must pass:
1. **Schema conformance** (`marketplace-listing.v1.schema.json`) — exact 40-char `commit_sha`, 64-char SHA-256 digests, HTTPS URLs.
2. **Metadata quality** — non-placeholder description (≥ 20 chars), valid SPDX license warning check, required evidence types/framework.
3. **Anti-spoof verification gate** — rejects self-claimed `verified` flags or missing maintainer review metadata.
4. **Compliance legal-review gate** — verified compliance packs must document legal-review scope in `verification.notes`.
5. **Static security audit** — `sampati-sdk marketplace audit` blocks `eval()`, `child_process`, lifecycle scripts, and hardcoded webhooks.
