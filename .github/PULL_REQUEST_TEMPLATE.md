# Pull Request

## What and Why
<!-- Describe the change and link the related issue or ADR. -->

## Verification Checklist
- [ ] `npm run build && npm test && npm run validate` pass
- [ ] `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` pass
- [ ] Frozen v1 contracts in `schemas/` stay backward-compatible (or include an ADR + `v2` major bump)
- [ ] No GPL/AGPL, Python, or proprietary code introduced (MIT license preserved)
- [ ] No real customer data, credentials, or tokens in fixtures or code

## Contributor Agreement (CLA) & DCO Sign-Off
- [ ] All commits in this PR include `Signed-off-by: Name <email>` (`git commit -s`)
- [ ] I agree to the terms of the [Contributor License Agreement](https://github.com/VayuX-Systems/sampati-sdk/blob/main/CONTRIBUTOR_LICENSE_AGREEMENT.md)
