# Evidence Schema Deprecation & Migration Policy

## Stability Guarantee

Frozen `v1` schemas (`1.0.0`) remain backwards-compatible for the entire `0.x` series.

## Deprecation Window

1. **Warning phase (minimum 1 minor release / 90 days):** deprecated fields remain accepted while migration guidance is published; automated deprecation warnings in `sampati-sdk migrate` and `sampati-sdk check` are planned for future schema revisions beyond `1.0.0`.
2. **Migration tooling:** `migrateEvidenceRecord` and `analyzePluginMigration` (`packages/js-sdk/src/migrate.ts`) provide deterministic field-rename codemods and actionable required-change reports.
3. **Breaking enforcement:** only happens in a new major schema version (`2.0.0`) accompanied by an ADR.

## CLI Usage

```bash
sampati-sdk migrate ./my-plugin --to 1.0.0
```
