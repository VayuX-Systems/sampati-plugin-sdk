# Example Country Compliance Pack (`country.india_example`)

Minimal worked example of a country compliance pack combining declarative controls, locale metadata, and jurisdiction disclaimers.

## Structure

- `manifest.yaml` — `plugin_type: "compliance"`, `runtime: "yaml"`, `framework: "IN-EXAMPLE"`
- `controls/controls.yaml` — `ControlDefinition` v1 rules using canonical `equals` operator
- `locales/en.json` — localized metadata, counting rules (`unique_obligations`), and non-legal-advice notice

## Validate & Audit

```bash
sampati-sdk validate .
sampati-sdk marketplace audit .
```
