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
