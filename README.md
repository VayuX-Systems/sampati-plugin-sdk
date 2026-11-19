# Sampati SDK

<p align="center">
  <img src="https://img.icons8.com/color/480/000000/plug.png" width="120" height="120">
  <br>
  <b>Developer Toolkit for Building Sampati Integrations</b>
  <br>
  <sub>Create connectors, packs, and scanners for the compliance platform</sub>
</p>

---

<div align="center">
  <img src="https://img.shields.io/badge/🔧-Open%20Source-MIT?style=for-the-badge">
  <img src="https://img.shields.io/badge/🐍-Python-orange?style=for-the-badge">
  <img src="https://img.shields.io/badge/⚛️-TypeScript-blue?style=for-the-badge">
  <img src="https://img.shields.io/badge/🚀-Build%20Connectors-green?style=for-the-badge">
</div>

---

## 🎯 What is the Sampati SDK?

The Sampati SDK provides tools, libraries, and documentation for building integrations with the Sampati compliance automation platform. Use it to create:

- **Connectors**: Integrate cloud services, SaaS apps, and tools
- **Packs**: Package compliance frameworks and controls
- **Scanners**: Build evidence collection tools
- **Notifiers**: Send alerts and notifications

---

## 📦 SDK Components

### Python SDK
```bash
pip install sampati-sdk
```

### TypeScript SDK
```bash
npm install @sampati/sdk
```

### CLI Tool
```bash
npm install -g @sampati/plugin-cli
sampati-plugin create my-connector
```

### Directory Structure

| Directory | Contents |
|-----------|----------|
| **spec/** | JSON schemas and protocol definitions |
| **python/** | Python SDK (`sampati_sdk` package) |
| **typescript/** | TypeScript SDK (`@sampati/sdk`) |
| **cli/** | `sampati-plugin` CLI tool |
| **conformance/** | Conformance test harness |
| **examples/** | Sample connectors, packs, scanners |
| **docs/** | Plugin author guide and RFCs |

---

## 🚀 Quick Start

### Python

```python
from sampati_sdk import SampatiClient

# Initialize client
client = SampatiClient(
    api_key="your-api-key",
    base_url="https://api.sampati.com"
)

# Create an evidence item
evidence = await client.evidence.create({
    "control_id": "ctrl_1",
    "type": "policy",
    "url": "https://example.com/policy.pdf"
})
```

### TypeScript

```typescript
import { SampatiClient } from '@sampati/sdk';

const client = new SampatiClient({
  apiKey: 'your-api-key',
  baseUrl: 'https://api.sampati.com'
});

// Create an evidence item
const evidence = await client.evidence.create({
  control_id: 'ctrl_1',
  type: 'policy',
  url: 'https://example.com/policy.pdf'
});
```

### CLI

```bash
# Create a new connector
sampati-plugin create aws-connector

# Run local tests
sampati-plugin test

# Package for distribution
sampati-plugin package

# Publish to marketplace
sampati-plugin publish
```

---

## 📚 Documentation

- **Plugin Author Guide**: [docs/plugin-author-guide.md](docs/plugin-author-guide.md)
- **Pack Authoring Guide**: [docs/pack-authoring.md](docs/pack-authoring.md)
- **Protocol Reference**: [spec/protocol/](spec/protocol/)
- **API Reference**: [docs/api-reference.md](docs/api-reference.md)
- **RFC Process**: [docs/rfcs/](docs/rfcs/)

---

## 🎨 Examples

The `examples/` directory contains sample implementations:

- **aws-connector/**: AWS cloud connector example
- **github-integration/**: GitHub PR evidence collection
- **jira-connector/**: Jira ticket compliance tracking
- **custom-pack/**: Custom framework pack example
- **evidence-scanner/**: PII detection scanner

---

## 🧪 Testing

### Run Conformance Tests

```bash
# Test your connector
sampati-plugin test

# Run against test harness
./conformance/run-tests.sh
```

### Local Development

```bash
# Install dependencies
pip install -e .[dev]  # Python
npm install           # TypeScript

# Run tests
pytest                 # Python
npm run test           # TypeScript

# Lint
ruff check
npm run lint
```

---

## 🔄 Versioning

We follow [Semantic Versioning](https://semver.org/):
- **MAJOR**: Breaking changes
- **MINOR**: New features (backward compatible)
- **PATCH**: Bug fixes

### Compatibility Matrix

| SDK Version | Sampati Version |
|-------------|-----------------|
| 0.1.x | 0.0.1-alpha |
| 0.2.x | 0.0.2-alpha |
| 1.0.x | 1.0.0 |

---

## 🤝 Contributing

We welcome contributions to the SDK! 

### Development Setup

```bash
# Fork and clone
git clone https://github.com/VayuX-Systems/sampati-sdk.git
cd sampati-sdk

# Install dev dependencies
pip install -e ".[dev]"
npm install

# Make changes and test
sampati-plugin test
pytest
npm run test

# Submit PR
git push origin feature/your-feature
```

See [AGENTS.md](AGENTS.md) for detailed contribution guidelines.

---

## 📅 Roadmap

```
v0.1.0 (Current) → v0.2.0 → v1.0.0
      [███████░░░░░] 70% Complete
            ↑
         This Week's Progress
```

### Upcoming Milestones

- **Q4 2024**: Connector testing framework
- **Q1 2025**: TypeScript SDK stable
- **Q2 2025**: v1.0 release

---

## 📜 License

**MIT License** - Free for commercial and non-commercial use

See [LICENSE](LICENSE) for details.

---

<p align="center">
  <img src="https://img.icons8.com/ios-filled/240/000000/coding.png" width="80" height="80">
  <br>
  <sub>🛠️ Build integrations • 📖 Read docs • 💬 Join discussions</sub>
</p>
