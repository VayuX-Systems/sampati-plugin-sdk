# Example Compliance Plugin

Minimal, self-contained example of a declarative YAML compliance plugin for the Sampati Plugin SDK. All identifiers, evidence types, and citations are synthetic.

## Structure

```text
examples/example-compliance-plugin/
├── manifest.yaml              # Plugin metadata, framework info, and required evidence types
├── mappings.yaml              # Optional: links this pack's controls to common controls
├── controls/
│   └── controls.yaml          # Declarative compliance controls evaluated against evidence
└── README.md
```

- **`manifest.yaml`**: Conforms to [`plugin-manifest.v1.schema.json`](../../schemas/plugin-manifest.v1.schema.json). Declares `plugin_type: "compliance"`, `runtime: "yaml"`, `entrypoint: "controls/controls.yaml"`, the target `framework` / `framework_version`, and `requires_evidence_types`. It also shows the optional common-control declaration: `mapping_file` points at `mappings.yaml`, and `common_controls_version` says which common-control list the pack maps against. A pack without these fields behaves exactly as before.
- **`mappings.yaml`**: Conforms to [`control-mapping.v1.schema.json`](../../schemas/control-mapping.v1.schema.json). Each entry links one control from this pack to one common control, so the same evidence can satisfy the same real-world control across many frameworks.
- **`controls/controls.yaml`**: Conforms to [`control-definition.v1.schema.json`](../../schemas/control-definition.v1.schema.json). Defines two minimal controls (`EXAMPLE-001`, `EXAMPLE-002`) using `rule.engine: "yaml"` and the documented `equals` operator.

## Local Validation & Tests

From the repository root:

```bash
# Build SDK and run test suite (includes contract test for this example)
npm run build
npm test

# Validate this plugin directory directly with the CLI
node packages/js-sdk/dist/cli.js validate examples/example-compliance-plugin
```
