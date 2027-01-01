# JavaScript / Rust Parity Matrix

The validator is the security boundary of this SDK, so the JavaScript and
Rust SDKs must accept and reject the same plugins, listings and URLs. This
matrix is the record of what each side implements. A pull request that adds
or changes a check updates this file and adds a case to the shared fixture
(`tests/fixtures/parity-cases.json`), which both test suites consume; error
categories and fixture outcomes must match even when message wording
differs. A test asserts every row below is filled and every fixture id
exists.

Status values: `yes` means implemented and tested, `no` means not
implemented with the reason in Notes, `n/a` means the check does not apply
to that SDK.

| Check | JS | Rust | Fixture | Notes |
| --- | --- | --- | --- | --- |
| Host classification (loopback/private/CGNAT/link-local/ULA/multicast/reserved/unspecified/internal/invalid, exotic IPv4 forms, IPv4-mapped IPv6) | yes | yes | url-rejects-127-1, url-rejects-integer-ip, url-rejects-hex-ip, url-rejects-octal-ip, url-rejects-ipv4-mapped-ipv6, url-rejects-cgnat, url-rejects-metadata-host | One shared classifier per SDK (`classifyHost` / `classify_host`); only `public` passes |
| Public HTTPS URL (scheme, credentials, placeholder hosts) | yes | yes | url-accepts-public-https, url-rejects-http-scheme, url-rejects-credentials, url-rejects-placeholder | Used for repository, archive, homepage and author URLs in both SDKs |
| DNS-to-private rejection with injected resolver | yes | yes | none | Tested with stubbed resolvers in both suites (`url-dns-to-private-rejected`); offline validation does not resolve, and the time-of-check/time-of-use gap is documented on the helpers |
| allowed_hosts grammar (hostname only, wildcard rules, no IP literals, duplicates) | yes | yes | allowed-host-valid, allowed-host-bare-star, allowed-host-public-suffix-wildcard, allowed-host-ip-literal, manifest-allowed-hosts-duplicate | |
| allowed_hosts matcher (single-label wildcard, dot boundary) | yes | yes | none | Covered by the allowed_hosts grammar/matcher tests in both suites |
| Manifest schema validation | yes | yes | manifest-old-without-common-controls | Same frozen v1 schema; Rust embeds a drift-tested copy |
| Manifest semantic checks (read_only, write scopes, network permission needs allowed_hosts, secret defaults, compliance framework, duplicate evidence types, homepage) | yes | yes | manifest-read-only-false, manifest-write-scope, manifest-homepage-private, manifest-duplicate-evidence | |
| Common-control declaration (provides_common_controls format/duplicates/known IDs) | yes | yes | manifest-provides-common-controls-valid, manifest-provides-common-controls-malformed, manifest-provides-common-controls-duplicate | Known-ID checking only when the caller supplies the registry |
| Declared plugin controls (provides_controls unique ids, titles, ID format, unknown ID warns) | yes | yes | manifest-provides-controls-valid, manifest-provides-controls-duplicate, manifest-provides-controls-bad-id, manifest-provides-controls-missing-title | |
| Mapping file declaration (compliance-only, relative path) | yes | yes | manifest-mapping-file-platform-rejected | Mapping file contents are checked by plugin-directory validation in both SDKs |
| Evidence record schema validation | yes | yes | none | Covered by schema/contract tests in both suites |
| Control definition schema and rule op enum | yes | yes | none | Covered by control validation tests in both suites |
| Listing schema validation (including $id, author bounds, contact email format) | yes | yes | listing-valid, listing-contact-must-be-email, listing-author-empty | Email format is asserted, not just annotated, in both SDKs |
| Listing semantic checks (description, license warning, framework/evidence requirements, duplicate versions, latest_verified_version) | yes | yes | listing-valid | |
| Listing URL fields (repository, archive, homepage, author URL) | yes | yes | listing-repository-integer-ip, listing-archive-cgnat, listing-homepage-private, listing-author-url-private | All go through the shared public-HTTPS classifier |
| Verified reviewer allowlist (non-allowlisted fails) | yes | yes | verified-non-allowlist-reviewer-fails, verified-allowlisted-reviewer-passes | |
| Future review date fails | yes | yes | future-review-date-fails | |
| Spoofed/self reviewer fails | yes | yes | spoof-reviewer-fails | |
| Missing/empty allowlist fails closed | yes | yes | missing-allowlist-fails-closed | JavaScript also fails closed when the bundled allowlist cannot be loaded |
| Plugin directory validation (entrypoint, symlink escape, nested controls, evidence/permission cross-checks) | yes | yes | none | Covered by plugin-directory tests in both suites; Windows path handling is tracked separately in #58 |
| Protocol request parsing (malformed, truncated, wrong type, oversized) | yes | yes | protocol-valid-manifest, protocol-truncated, protocol-wrong-type, protocol-unknown-method | 1 MiB cap in both SDKs; Rust has no unwrap/expect on untrusted input and clippy warns on new ones |
| Secret redaction and leak finding | yes | yes | none | Covered by security tests in both suites |
| Audit scanner (content rules, archive rescan) | yes | no | none | JavaScript CLI concern; Rust plugins are audited through the CLI. Deferred in writing here, not silently |
| Signing and signature verification | yes | no | none | JavaScript CLI concern today; the signature schema is shared. Deferred in writing here |
| Compatibility ranges and update checks | yes | no | none | JavaScript CLI concern today. Deferred in writing here |
| Playground, dev watcher, mock evidence, migration, scaffold and marketplace index building | yes | no | none | CLI-only surface; the Rust SDK is a library for plugin authors, not a CLI |
| Resilience helpers (retry, rate limiter, cursor pagination) | yes | yes | none | Covered by resilience tests in both suites |
| Contract test harnesses (platform and compliance) | yes | yes | none | Covered by contract tests in both suites |

## Named-test checklist for the validator/parity bundle

| Named test from the bundle | Where it lives |
| --- | --- |
| url-rejects-* and url-accepts-public-https table | `tests/fixtures/parity-cases.json`, run by `packages/js-sdk/tests/parity.test.ts` and `crates/sampati-sdk/tests/parity.rs` |
| url-dns-to-private-rejected | Both parity test files, stubbed resolver, no real DNS |
| listing-schema-has-id | Listing schema `$id`; asserted through listing validation and the schema files |
| listing-contact-must-be-email | Shared fixture `listing-contact-must-be-email` |
| listing-homepage-must-be-public-https | Shared fixtures `listing-homepage-must-be-public-https` and `listing-homepage-private` |
| listing-author-required-nonempty | Shared fixture `listing-author-empty` |
| shared-fixtures-js / shared-fixtures-rust | The two parity test files consuming one fixture |
| parity-matrix-complete | `packages/js-sdk/tests/parity.test.ts` reads this file |
| protocol-malformed-input-returns-err, protocol-truncated-input-returns-err, protocol-oversized-input-rejected | Shared protocol table plus the oversized case in both parity test files |
| no-unwrap-on-input-paths | `clippy::unwrap_used` and `clippy::expect_used` warnings in the Rust library; the only allowance is the compile-time secret-pattern constants, with the reason in a comment |
| verified-non-allowlist-reviewer-fails, future-review-date-fails, spoof-reviewer-fails, missing-allowlist-fails-closed | Shared listing fixtures, run in both languages |
