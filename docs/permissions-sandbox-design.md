# Plugin Permissions Manifest & Sandbox Enforcement Design

## Permission Model

Plugins run as subprocesses (`env_clear()`, stdin/stdout JSON, timeout enforced) with the host backend's OS user privileges (no OS-level sandbox yet). Permissions declare:
- **Credentials / API scopes** (strictly `read_only: true` in v1)
- **Outbound network allowlist** (`allowed_hosts`, optional backwards-compatible field)
- **Install-time consent**: Sampati CE renders declared scopes and hosts before enabling a plugin, and requires re-consent whenever an update adds permissions (see `diffPermissions` in `packages/js-sdk/src/updates.ts`).

## Prototype Enforcement (`NetworkSandbox`)

`NetworkSandbox` (`packages/js-sdk/src/security.ts`) wraps `fetch` and blocks any outbound URL whose hostname does not match an exact host or `*.suffix` pattern in the allowlist, throwing `NetworkSandboxError` before any network request leaves the process.

## Backwards-Compatibility & Migration Path

- Existing v1 plugins without `allowed_hosts` continue to validate and run with zero breaking changes.
- New and updated plugins should declare explicit read-only scopes and host patterns so CE can progressively enforce stricter egress controls.

## allowed_hosts grammar and matcher

- Entries are hostnames only (no scheme/port/path/userinfo), optionally with
  one leading `*.` wildcard covering exactly one label
  (`*.example.com` matches `api.example.com`, not `example.com` or
  `a.b.example.com`). Bare `*`, public-suffix wildcards (`*.com`, `*.co.in`),
  IP literals, and private/loopback/internal hosts are rejected in schema
  and validator (JS and Rust).
- Matching is dot-boundary safe and case/trailing-dot normalised. Only
  https requests are allowed; credentials in URLs are rejected; every
  redirect hop is re-validated with a hop cap.
- Scaffolds emit `allowed_hosts: []`; a network permission without declared
  hosts fails validation with guidance.
- Sandbox honesty: CE sandboxing is opt-in/off by default today. SDK docs
  and defaults must not imply plugins are sandboxed by default.
