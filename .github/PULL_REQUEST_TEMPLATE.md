## Base branch

- [ ] This PR targets the `Development` branch (not `main` — `main` is maintainer-only/release; PRs to `main` will be asked to retarget).

# Pull Request

## What and Why
<!-- Describe the change and link the related issue or ADR. -->

## Verification Checklist
- [ ] `npm run build && npm test && npm run validate` pass
- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` pass
- [ ] Frozen v1 contracts in `schemas/` stay backward-compatible (or include an ADR + `v2` major bump)
- [ ] No GPL/AGPL, Python, or proprietary code introduced (MIT license preserved)
- [ ] No real customer data, credentials, or tokens in fixtures or code
- [ ] **If modifying `marketplace/`:** exact artifact URL, checksum and signature status, and maintainer verification of `pack.toml` `[distribution]` fields are recorded below (see `docs/PACK_SIGNING_AND_DISTRIBUTION.md`).

## Contributor License Agreement (CLA) & DCO
- [ ] Every commit includes a valid `Signed-off-by: Name <email>` trailer (`git commit -s`).
> **CLA:** CLA Assistant checks your CLA status automatically — there is no CLA checkbox to tick. First-time contributors will be prompted by the CLA Assistant bot on this PR to sign the [`CONTRIBUTOR_LICENSE_AGREEMENT.md`](https://github.com/VayuX-Systems/sampati-plugin-sdk/blob/Development/CONTRIBUTOR_LICENSE_AGREEMENT.md); please follow the bot's prompt to sign.
