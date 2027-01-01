# Country Pack Authoring Guide

Country packs bundle a local compliance framework, evidence requirements, locale strings, and jurisdiction notices so regional partners can ship packs on the same Sampati engine without touching core code.

## Quick Scaffold

```bash
sampati-sdk init country "India" --out ./packs
sampati-sdk validate ./packs/sampati-country-pack-india
sampati-sdk marketplace audit ./packs/sampati-country-pack-india
```

## Recommended Structure

```
sampati-country-pack-<country>/
├── manifest.yaml            # plugin_type: "compliance", runtime: "yaml"
├── controls/
│   └── controls.yaml        # ControlDefinition v1 entries
├── locales/
│   └── en.json              # localized labels & jurisdiction disclaimers
└── README.md                # scope, counting rules, citations, non-legal-advice notice
```

## Worked Example

See [examples/example-country-pack](../examples/example-country-pack/) for a complete minimal country pack that passes `validate` and `marketplace audit`.

## Review & Versioning

- Pin SemVer versions for both the pack (`version`) and the underlying regulation (`framework_version`).
- Before claiming `verified` status, meet the verified-status requirements documented in [compliance-pack-guide.md](compliance-pack-guide.md).
