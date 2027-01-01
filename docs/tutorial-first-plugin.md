# Build Your First Sampati Plugin in 30 Minutes

Go from zero to a validated, audited plugin ready for the Sampati Marketplace.

## 1. Scaffold a plugin (2 min)

```bash
# TypeScript / Node.js
sampati-sdk init platform "My Service" --out ./my-plugins
```

> **Python is not supported.** There is no Python SDK — build platform plugins in TypeScript/JavaScript (recommended) or Rust, and author compliance/country packs in YAML. `sampati-sdk init python` is rejected.

## 2. Generate mock evidence fixtures (3 min)

Test rules and downstream checks without connecting live cloud accounts:

```bash
sampati-sdk mock-evidence identity_config --count 2 --out ./fixtures/identity.json
```

## 3. Run & iterate locally (10 min)

```bash
# Run once with formatted validation & secret-leak check
sampati-sdk run ./my-plugins/sampati-plugin-my-service --method collect

# Watch mode (hot-reload on file changes)
sampati-sdk dev ./my-plugins/sampati-plugin-my-service --method manifest
```

## 4. Validate, check compatibility & audit (5 min)

```bash
sampati-sdk validate ./my-plugins/sampati-plugin-my-service
sampati-sdk check ./my-plugins/sampati-plugin-my-service --ce-version 0.1.0
sampati-sdk marketplace audit ./my-plugins/sampati-plugin-my-service
```

## 5. Submit to the Marketplace (10 min)

Push your clean commit, create a GitHub Release with the `.tgz` asset, and run:

```bash
sampati-sdk marketplace submit ./my-plugins/sampati-plugin-my-service \
  --repo https://github.com/YOUR_ORG/sampati-plugin-my-service \
  --out ./marketplace
```

Open a PR touching only `marketplace/plugins/<plugin_id>/listing.json` signed with `git commit -s`.
