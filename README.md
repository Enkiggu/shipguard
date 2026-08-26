# ShipGuard — Production-Grade Software Supply Chain Security Platform

[![Go Version](https://img.shields.io/badge/Go-1.23-00ADD8?style=flat&logo=go)](https://golang.org)
[![Next.js](https://img.shields.io/badge/Next.js-15.1-000000?style=flat&logo=next.js)](https://nextjs.org)
[![NATS JetStream](https://img.shields.io/badge/NATS-JetStream-27AAE1?style=flat&logo=nats.io)](https://nats.io)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?style=flat&logo=postgresql)](https://postgresql.org)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat&logo=docker)](https://docker.com)
[![Security Policy](https://img.shields.io/badge/Security-Gated-10B981?style=flat&logo=githubactions)](https://github.com)

**ShipGuard** is an enterprise-grade software supply chain security platform that connects to GitHub repositories, analyzes source code and dependencies across multiple ecosystems, generates verified Software Bill of Materials (SBOMs), detects secrets and vulnerable packages, evaluates software licenses, calculates transparent repository risk scores, integrates into CI/CD pipelines as an automated security gate, and generates non-repudiation compliance reports.

---

## 1. Architecture Overview

```mermaid
flowchart TD
    subgraph External["External Ecosystem"]
        GH[GitHub Repositories / PRs]
        GHA[GitHub Actions CI/CD Gate]
        GHApp[GitHub App / Webhooks]
    end

    subgraph Ingress["Edge & Ingress Layer"]
        API[ShipGuard API - Go Chi / slog / OTel]
        RateLimit[(Redis - Token Bucket & Rate Limiter)]
        Auth[RBAC & Tenant Isolation]
    end

    subgraph Messaging["Asynchronous Queue & Event Broker"]
        NATS[NATS JetStream - Stream: SCAN_JOBS]
        DLQ[Dead-Letter Queue - Failed Jobs]
    end

    subgraph Workers["Scan Orchestrator & Scanner Workers"]
        WorkerPool[Isolated Scan Workers - Non-Root Sandbox]
        subgraph Scanners["Pluggable Scanner Modules"]
            DepDiscovery[Dependency Analyzer - Lockfiles]
            SBOMGen[SBOM Engine - CycloneDX & SPDX JSON]
            VulnScanner[Vulnerability Engine - OSV / GHSA / Grype]
            SecretScanner[Secret Scanner - Gitleaks & Redaction]
            LicenseScanner[License Classifier - SPDX Compliance]
        end
        NormEngine[Normalization & Deduplication Engine]
        PolicyEngine[Security Policy Engine - PASS/WARN/FAIL]
        RiskEngine[Risk Scoring Engine - 0-100 & A-F Breakdown]
    end

    subgraph Storage["Persistence & Artifact Storage"]
        PG[(PostgreSQL 16 - System of Record / Multi-Tenant)]
        MinIO[(MinIO / S3 - SBOMs, PDF/JSON Reports & Checksums)]
        AuditLog[(Immutable Audit Log)]
    end

    subgraph Frontend["Security SaaS Dashboard"]
        NextUI[Next.js 15 App Router / Tailwind CSS / shadcn/ui]
        Charts[Recharts Risk / Dependency / Vuln Analytics]
        ReportsUI[Interactive SBOM, Findings & Report Downloader]
    end

    GHApp -->|Webhook HMAC-SHA256| API
    GHA -->|CI Check / Scan Gate| API
    API --> RateLimit
    API --> Auth
    API --> NATS
    NATS --> WorkerPool
    WorkerPool --> Scanners
    Scanners --> NormEngine
    NormEngine --> PolicyEngine
    PolicyEngine --> RiskEngine
    RiskEngine --> PG
    RiskEngine --> MinIO
    RiskEngine --> AuditLog
    WorkerPool -->|Dead-letter on max retry| DLQ
    API --> PG
    API --> MinIO
    NextUI --> API
    API -->|GitHub Checks API Update| GH
```

---

## 2. Core Capabilities & Engineering Highlights

### 🛡️ Safe Isolated Repository Checkout
- **Zero Arbitrary Script Execution**: Build tools (`npm install`, `pip install`, `mvn package`, `gradle build`, `cargo build`) are **never** executed against untrusted user code.
- **Ephemeral Sandbox Workspaces**: Shallow clone (`--depth 1`) into temporary isolated directories with size limits ($200\text{ MB}$ cap), execution timeouts ($120\text{s}$), and automatic cleanup (`defer os.RemoveAll`).

### 📦 Multi-Ecosystem Dependency Discovery & PURL Normalization
- Native high-performance parsers for:
  - **JavaScript/TypeScript**: `package.json`, `package-lock.json` (v1/v2/v3), `yarn.lock`, `pnpm-lock.yaml`
  - **Python**: `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `pyproject.toml`
  - **Go**: `go.mod`, `go.sum`
  - **Java**: `pom.xml`, `build.gradle`, `gradle.lockfile`
  - **Rust**: `Cargo.lock`, `Cargo.toml`
- Unified normalization to Package URLs (PURL, e.g. `pkg:npm/axios@1.7.0`, `pkg:golang/github.com/gin-gonic/gin@v1.9.1`).

### 📜 Dual-Standard SBOM Generation & Validation
- Outputs **CycloneDX 1.5 JSON** and **SPDX 2.3 JSON** specifications.
- Validates generated SBOM structures against schema definitions.
- Generates cryptographic SHA-256 checksums stored alongside artifacts in S3/MinIO.

### 🔍 Vulnerability Intelligence, Deduplication & Fix Guidance
- Queries OSV (Open Source Vulnerabilities) API with batch processing and embedded offline intelligence.
- Canonical ID normalization prioritizing stable identifiers (`CVE-*` > `GHSA-*` > `OSV-*`).
- Extracts CVSS v3 vectors and scores.
- Computes actionable remediation guidance (affected range, fixed version, upgrade advice).

### 🔑 Secret Detection, Strict Redaction & Cryptographic Fingerprinting
- Gitleaks-compatible regex pattern rules and Shannon entropy scoring to detect cloud credentials, GitHub PATs, messaging tokens, payment keys, private RSA/EC keys, database URIs, and provider API keys.
- **Mandatory Secret Redaction**: Raw secret strings are **never** stored, logged, or exported. Masked format: `ghp_1234****************abcd`.
- **Deterministic Fingerprinting**: `SHA256(rule_id + file_path + line_num + normalized_match)` enables cross-scan tracking and suppression persistence.

### ⚖️ License Classification & Policy Evaluation
- SPDX license normalization (MIT, Apache-2.0, BSD-2/3-Clause, ISC, MPL-2.0, LGPL-3.0, GPL-3.0, AGPL-3.0).
- Categorization into `ALLOWED`, `REVIEW_REQUIRED`, and `FORBIDDEN` copyleft licenses.

### 📊 Transparent, Explainable Risk Scoring Model
- Linear, non-black-box risk score from $0 \dots 100$ and letter grades ($A, B, C, D, F$):
  - **Critical Vulnerability**: $+20$ points
  - **High Vulnerability**: $+8$ points
  - **Medium Vulnerability**: $+3$ points
  - **Exposed Secret**: $+25$ points
  - **Forbidden Copyleft License**: $+12$ points
  - **Review Required License**: $+4$ points
  - **Remediation & Governance Credit**: Up to $-15$ points for triaged findings.

### 🚦 CI/CD Security Gate & GitHub Checks
- Evaluates policy conditions producing `PASS`, `WARN`, or `FAIL`.
- Distinguishes preexisting baseline findings vs new findings in PRs (`FailOnlyOnNewFindings`).
- Reusable `shipguard-action` GitHub Action for pull request automated checks.

---

## 3. Technology Stack

| Layer | Technologies |
|---|---|
| **Backend / Orchestrator** | Go 1.23, Chi Router, pgx/v5, slog structured logging, OpenTelemetry, Prometheus metrics |
| **Frontend UI** | Next.js 15 App Router, React 19, TypeScript, Tailwind CSS, Lucide Icons, Recharts |
| **Database** | PostgreSQL 16 (System of Record, Multi-Tenant RBAC) |
| **Messaging & Queues** | NATS JetStream (Durable scan jobs stream, retries, Dead-Letter Queue) |
| **Caching & Rate Limiting** | Redis 7 (Sliding window rate limiting on API & webhooks) |
| **Artifact Storage** | MinIO / AWS S3 (Encrypted SBOMs, JSON & PDF security reports with SHA-256 integrity) |
| **Observability** | Prometheus, Grafana, OpenTelemetry |

---

## 4. Quickstart & Local Development

### Option A: Complete Docker Compose Stack (9 Services)

```bash
# Clone the repository
git clone https://github.com/Enkiggu/shipguard.git
cd shipguard

# Launch the entire platform
docker compose up --build
```

Access services:
- **Web Dashboard**: `http://localhost:3000`
- **REST API**: `http://localhost:8080`
- **Prometheus Metrics**: `http://localhost:9090`
- **Grafana Dashboards**: `http://localhost:3001`
- **MinIO Console**: `http://localhost:9001`

The Compose stack requires database, JWT, object-storage and dashboard credentials to be supplied through environment variables. No production credentials are stored in the repository.

### Option B: Standalone Native Execution

```bash
# 1. Run backend unit & security tests
go test -v ./...

# 2. Run API Server (uses high-performance in-memory fallback stores)
go run ./apps/api/cmd/server

# 3. In another terminal, run Scan Worker
go run ./apps/worker/cmd/worker

# 4. In another terminal, run Next.js Web UI
cd apps/web
npm install
npm run dev
```

---

## 5. Security & Invariant Test Suite

ShipGuard includes automated unit and security tests proving the 10 critical security invariants:

```bash
go test -v ./...
```

```text
=== RUN   TestTenantIsolation_NoCrossTenantAccess
--- PASS: TestTenantIsolation_NoCrossTenantAccess (0.00s)
=== RUN   TestVerifyWebhookSignature_Valid
--- PASS: TestVerifyWebhookSignature_Valid (0.00s)
=== RUN   TestVerifyWebhookSignature_Invalid
--- PASS: TestVerifyWebhookSignature_Invalid (0.00s)
=== RUN   TestVerifyWebhookSignature_MissingHeader
--- PASS: TestVerifyWebhookSignature_MissingHeader (0.00s)
=== RUN   TestPolicyEngine_PassOnCleanRepo
--- PASS: TestPolicyEngine_PassOnCleanRepo (0.00s)
=== RUN   TestPolicyEngine_FailOnCritical
--- PASS: TestPolicyEngine_FailOnCritical (0.00s)
=== RUN   TestPolicyEngine_FailOnForbiddenLicense
--- PASS: TestPolicyEngine_FailOnForbiddenLicense (0.00s)
=== RUN   TestCalculateRisk_ZeroRisk
--- PASS: TestCalculateRisk_ZeroRisk (0.00s)
=== RUN   TestCalculateRisk_CriticalAndSecret
--- PASS: TestCalculateRisk_CriticalAndSecret (0.00s)
=== RUN   TestCalculateRisk_GradeThresholds
--- PASS: TestCalculateRisk_GradeThresholds (0.00s)
=== RUN   TestRedactSecret
--- PASS: TestRedactSecret (0.00s)
=== RUN   TestGenerateSecretFingerprint_Deterministic
--- PASS: TestGenerateSecretFingerprint_Deterministic (0.00s)
=== RUN   TestAuthService_JWT
--- PASS: TestAuthService_JWT (0.00s)
=== RUN   TestAuthService_PasswordHashing
--- PASS: TestAuthService_PasswordHashing (0.18s)
PASS
```

---

## 6. GitHub Action CI/CD Integration

To gate your repository's CI pipeline using ShipGuard:

```yaml
name: ShipGuard Security Gate

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: Enkiggu/shipguard/action@main
        with:
          api-url: ${{ secrets.SHIPGUARD_API_URL }}
          token: ${{ secrets.SHIPGUARD_TOKEN }}
          fail-on-policy-violation: true
```

---

## 7. Threat Model & Trust Boundaries

For the complete STRIDE threat analysis, attacker models, and asset security classifications, refer to [THREAT_MODEL.md](THREAT_MODEL.md).

---

## 8. License

Copyright © Ömer Faruk. No license is granted for reuse or redistribution unless stated otherwise.
