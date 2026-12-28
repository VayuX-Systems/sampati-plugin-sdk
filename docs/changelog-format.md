# Plugin Changelog Format & Update Checks

Use clear SemVer release notes in `listing.json` (`release_notes`) and `CHANGELOG.md` so `sampati-sdk updates` and Sampati CE can surface severity accurately.

## Conventions

- Prefix security releases with **`Security:`** or reference the advisory (`CVE-...`) so update checks flag `severity: "security"`.
- Bump **major** version for breaking config/evidence changes, **minor** for new evidence types, **patch** for bug fixes.
- Whenever a new release adds permissions, Sampati CE displays the permission diff (`diffPermissions`) and requires explicit admin re-consent.

## CLI Usage

```bash
sampati-sdk updates marketplace/registry.json --installed github.org@0.0.9,aws.account@0.1.0
```
