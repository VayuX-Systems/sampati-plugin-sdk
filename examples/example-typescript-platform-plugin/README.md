# Example TypeScript Platform Plugin

The reference platform plugin to copy: TypeScript, declared read-only
permissions, one declared outbound host, evidence collected through SDK
APIs only (`NetworkSandbox`, `buildEvidenceRecord`, `ctx.sanitize`), and
common-control declarations (`provides_common_controls` and
`provides_controls`) so its MFA evidence can satisfy the same control
across frameworks. The matching declarative control with a real operator
(`mfa_enabled eq true`) lives in
`../example-compliance-plugin/controls/controls.yaml`.

## Run it

```bash
npm test
npx sampati-sdk validate .
npx sampati-sdk marketplace audit .
npm install
npm run build
```

Note: the SDK is not published to npm yet. Until the first registry
publish, install it from a Sampati Plugin SDK checkout instead of
`npm install`: run `npm pack` in `packages/js-sdk/` there, then
`npm install <path-to-the-tarball>` here.

Python is not supported for Sampati plugins; build platform plugins in
TypeScript/JavaScript or Rust, and author compliance/country packs in
YAML.
