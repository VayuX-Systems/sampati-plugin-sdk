# 🧑‍💻 Sampati SDK Developer Guide

<p align="center">
  <img src="https://img.icons8.com/color/480/000000/code.png" width="120" height="120">
  <br>
  <b>Building Integrations for Sampati</b>
  <br>
  <sub>Create connectors, packs, and scanners</sub>
</p>

---

## 🎯 Table of Contents

1. [Getting Started](#-getting-started)
2. [Project Structure](#-project-structure)
3. [Building Connectors](#-building-connectors)
4. [Creating Packs](#-creating-packs)
5. [Building Scanners](#-building-scanners)
6. [Testing](#-testing)
7. [Publishing](#-publishing)
8. [API Reference](#-api-reference)

---

## 🚀 Getting Started

### Prerequisites

```yaml
Python: 3.9+
Node.js: 18+
npm: 8+ or yarn
pnpm: 8+ (recommended)
Docker: For local testing
```

### Development Setup

```bash
# Clone the SDK repo
git clone https://github.com/VayuX-Systems/sampati-sdk.git
cd sampati-sdk

# Install all dependencies
npm install

# Install Python SDK
pip install -e .[dev]

# Verify installation
sampati-plugin --version
```

---

## 🏗️ Project Structure

```
sampati-sdk/
├── spec/                          # Protocol specifications
│   ├── protocol.json             # Plugin protocol definition
│   └── schemas/                  # JSON schemas
├── python/                        # Python SDK
│   └── sampati_sdk/
│       ├── client.py             # Main client
│       ├── types.py              # Type definitions
│       └── utils.py              # Utilities
├── typescript/                    # TypeScript SDK
│   └── src/
│       ├── client.ts
│       ├── types.ts
│       └── index.ts
├── cli/                           # CLI tool
│   └── src/
│       ├── create.ts             # Scaffold templates
│       ├── test.ts               # Testing utilities
│       └── package.ts            # Packaging
├── examples/                      # Example connectors
│   ├── aws-connector/
│   ├── github-integration/
│   └── jira-connector/
├── docs/                          # Documentation
│   ├── plugin-author-guide.md
│   ├── pack-authoring.md
│   └── api-reference.md
└── package.json
```

---

## 🔌 Building Connectors

### Connector Types

| Type | Purpose | Examples |
|------|---------|----------|
| **Cloud** | AWS, GCP, Azure | S3 bucket, KMS key |
| **SaaS** | GitHub, Slack | PR status, channel activity |
| **Security** | Splunk, Datadog | Security findings |
| **DevOps** | Jira, ServiceNow | Ticket compliance |

### Sample Connector Structure

```typescript
// connectors/github-connector/src/index.ts
import { SampatiClient } from '@sampati/sdk'

class GithubConnector {
  constructor(private client: SampatiClient, private config: Config) {}

  async fetchEvidence(frameworkId: string) {
    const pulls = await this.github.getPullRequests()
    
    for (const pr of pulls) {
      if (pr.merged && this.isCompliancePR(pr)) {
        await this.client.evidence.create({
          control_id: 'ctrl_123',
          type: 'screenshot',
          url: pr.html_url,
          metadata: {
            pr_number: pr.number,
            merged_at: pr.merged_at
          }
        })
      }
    }
  }
}
```

### Required Methods

```typescript
interface Connector {
  // Initialize the connector
  initialize(config: ConnectorConfig): Promise<void>
  
  // Fetch evidence from the service
  fetchEvidence(options: FetchOptions): Promise<Evidence[]>
  
  // Test connectivity
  testConnection(): Promise<boolean>
  
  // Get supported evidence types
  getSupportedTypes(): string[]
}
```

---

## 📦 Creating Packs

### Pack Structure

```bash
# Create a new pack
sampati-plugin create-pack dpdp-act-pack

# Structure
dpdp-act-pack/
├── manifest.json                 # Pack metadata
├── controls/
│   ├── access-control.json
│   └── data-protection.json
├── mappings/
│   └── control-mappings.json
├── tests/
│   └── test_pack.ts
└── README.md
```

### Manifest Example

```json
{
  "name": "DPDP Act 2023",
  "version": "1.0.0",
  "description": "Digital Personal Data Protection Act compliance pack",
  "author": "VayuX Systems",
  "license": "Apache-2.0",
  "controls": 45,
  "framework": "dpdp"
}
```

---

## 🧪 Testing

### Run Connector Tests

```bash
# Test a specific connector
sampati-plugin test connectors/aws-connector

# Run all tests
npm run test

# Run conformance tests
./conformance/run-tests.sh
```

### Local Development with Docker

```bash
# Start local Sampati environment
docker compose -f ../deploy/docker-compose.yml up -d

# Run connector tests
sampati-plugin test --local

# Debug with verbose logging
sampati-plugin test --verbose --debug
```

---

## 📤 Publishing

### Package a Connector

```bash
# Package the connector
sampati-plugin package

# Verify the package
sampati-plugin verify

# Publish to marketplace
sampati-plugin publish
```

### Version Requirements

- Follow semantic versioning (SemVer)
- Major version for breaking changes
- Update documentation with each release

---

## 📚 API Reference

### Client Initialization

```typescript
const client = new SampatiClient({
  apiKey: process.env.SAMPATI_API_KEY,
  baseUrl: 'https://api.sampati.com',
  timeout: 30000
})
```

### Key APIs

#### Evidence API
```typescript
// Create evidence
await client.evidence.create({
  control_id: 'ctrl_1',
  type: 'policy',
  url: 'https://example.com/policy.pdf',
  expires_at: '2025-12-31T23:59:59Z'
})

// List evidence
const evidence = await client.evidence.list({
  filter: { status: 'valid', type: 'policy' },
  limit: 50
})
```

#### Controls API
```typescript
// Get control status
const status = await client.controls.getStatus('ctrl_1')

// Update control status
await client.controls.updateStatus('ctrl_1', 'pass', {
  evidence_count: 3,
  verified_by: 'user_123'
})
```

#### Audit API
```typescript
// Create audit
await client.audit.create({
  name: 'Q4 2024 Audit',
  framework_id: 'fw_1',
  scheduled_date: '2025-01-15'
})
```

---

## 🎯 Best Practices

1. **Handle errors gracefully** - All external calls can fail
2. **Respect rate limits** - Implement backoff strategies
3. **Cache aggressively** - Reduce API calls
4. **Log comprehensively** - Use structured logging
5. **Validate inputs** - Check config and data
6. **Test thoroughly** - Mock external services

---

## 🤝 Contributing

We welcome contributions to the SDK!

### Development Workflow

```bash
# Fork and create feature branch
git checkout -b feature/new-connector

# Make changes with tests
sampati-plugin test

# Run lint and type-check
npm run lint
npm run type-check

# Commit with conventional commits
git commit -m "feat: add new connector for service"

# Push and create PR
git push origin feature/new-connector
```

See [AGENTS.md](AGENTS.md) for detailed guidelines.

---

## 📅 Roadmap

```
v0.1.0 (Current) → v0.2.0 → v1.0.0
   [███████░░░░░] 70% Complete
         ↑
       This Week's Progress
```

### What's Being Built

- [ ] Additional CLI commands
- [ ] Better error messages
- [ ] TypeScript SDK enhancements
- [ ] Connector marketplace
- [ ] v1.0 API stability

---

<p align="center">
  <img src="https://img.icons8.com/ios-filled/240/000000/coding.png" width="80" height="80">
  <br>
  <sub>🛠️ Build integrations • 📖 Read docs • 💬 Join discussions</sub>
</p>
