# ShipGuard Threat Model & Security Architecture (STRIDE)

This document details the comprehensive threat model, asset taxonomy, trust boundaries, and security mitigations implemented across the **ShipGuard** software supply chain security platform.

---

## 1. Trust Boundaries & Architecture

```mermaid
graph TD
    subgraph Untrusted["Untrusted External Zone"]
        Attacker[Potential Attacker / External PR]
        GH[GitHub Webhook / Actions API]
    end

    subgraph Edge["Ingress & Edge Boundary (DMZ)"]
        WAF[Reverse Proxy / TLS Termination]
        API[ShipGuard API - Chi / OTel / Slog]
        Redis[(Redis - Sliding Window Rate Limiter)]
    end

    subgraph Internal["Internal Message & Persistence Boundary"]
        NATS[NATS JetStream Queue Broker]
        PG[(PostgreSQL 16 - Multi-Tenant DB)]
        S3[(MinIO / S3 - Encrypted Artifact Storage)]
    end

    subgraph Sandbox["Untrusted Code Execution Sandbox Boundary"]
        Worker[Isolated Scan Worker - Non-Root]
        TempWorkspace[Ephemeral Temp Workspace - Read-Only AST]
        Scanners[Multi-Scanner Engine - AST/Lockfile Parsers]
    end

    Attacker -.->|Forged Webhook / Malicious Repo| Edge
    GH -->|HMAC-SHA256 Webhook| API
    API --> Redis
    API --> PG
    API --> NATS
    NATS --> Worker
    Worker --> TempWorkspace
    TempWorkspace --> Scanners
    Scanners --> PG
    Scanners --> S3
```

---

## 2. Asset Identification & Criticality

| Asset | Sensitivity | Integrity Requirement | Primary Threat | Mitigation |
|---|---|---|---|---|
| **GitHub App Credentials** | Critical | High | Credential Leakage / Impersonation | Asymmetric RSA Private Keys kept in memory; short-lived installation access tokens (expires in 10m). Never stored in DB. |
| **User & Tenant Data** | High | High | Cross-Tenant Access / IDOR | Tenant context strictly derived from JWT claims; enforced via repository queries where `organization_id = $1`. |
| **Detected Raw Secrets** | Critical | High | Leakage in Logs / UI / Reports | Strict regex & Shannon entropy redaction (`ghp_1234****************abcd`). Only irreversible SHA-256 fingerprints stored. |
| **SBOM & Audit Reports** | Medium | Critical | Tampering / Falsification | Immutable SHA-256 integrity checksum calculated at creation and validated on download. |
| **Scan Worker Infrastructure**| Critical | High | RCE / Sandbox Escape | Zero arbitrary script execution (`npm install`, `pip install` banned). Ephemeral directory creation and guaranteed `defer os.RemoveAll`. |

---

## 3. STRIDE Threat Analysis & Mitigations

### 3.1. Spoofing (Identity & Authenticity)
- **Threat**: Attacker sends forged GitHub webhook payloads to trigger unauthorized scans or forge check statuses.
  - **Mitigation**: Every incoming webhook payload is verified using `HMAC-SHA256` (`X-Hub-Signature-256`) against the shared secret. Payloads without matching signatures or missing headers are rejected with `401 Unauthorized` before parsing.
- **Threat**: Attacker attempts JWT signature tampering to forge tenant roles.
  - **Mitigation**: HMAC-SHA256 / RS256 token verification with strict algorithm whitelisting in `internal/auth/auth.go`.

### 3.2. Tampering (Data Integrity)
- **Threat**: Alteration of generated SBOMs or security compliance reports in transit or at rest.
  - **Mitigation**: Every generated CycloneDX, SPDX, JSON, and PDF report calculates a cryptographic SHA-256 checksum upon generation. This checksum is stored alongside the metadata and served in the `X-Checksum-SHA256` HTTP header.
- **Threat**: Finding deletion to hide vulnerabilities.
  - **Mitigation**: Hard deletion of findings is strictly prohibited. Findings can only transition through auditable states (`OPEN` $\to$ `SUPPRESSED` / `FALSE_POSITIVE` / `RESOLVED`) requiring mandatory justification and actor tracking.

### 3.3. Repudiation (Auditability)
- **Threat**: Malicious insider suppresses critical vulnerabilities without accountability.
  - **Mitigation**: Immutable audit logs are stored in `audit_logs` tracking `actor`, `action`, `resource_type`, `resource_id`, `metadata`, and `ip_address`. Audit logs cannot be modified or deleted via API.

### 3.4. Information Disclosure (Confidentiality)
- **Threat**: Cross-tenant data leakage (Tenant A viewing Tenant B's vulnerabilities or SBOMs).
  - **Mitigation**: Multi-tenant database schema with mandatory `organization_id` foreign keys and query constraints. Automated test `TestTenantIsolation_NoCrossTenantAccess` guarantees cross-tenant isolation.
- **Threat**: Plaintext secret exposure in UI dashboards, API responses, or PDF exports.
  - **Mitigation**: High-entropy strings and credentials matched by Gitleaks rules are redacted prior to persistence (`internal/secrets/scanner.go`). Full raw secrets are never written to disk, database, memory logs, or exported reports.

### 3.5. Denial of Service (Availability)
- **Threat**: Repository Bomb / Zip Slip / Oversized Git Clones consuming worker disk or memory.
  - **Mitigation**:
    1. Maximum repository size limit strictly enforced (200MB threshold).
    2. Clone and scan timeouts enforced via `context.WithTimeout` (120 seconds).
    3. Redis-backed sliding window rate limiter on API ingress and webhooks.
    4. Concurrency limits and Dead-Letter Queue (DLQ) in NATS JetStream consumer preventing poison pill retry loops.

### 3.6. Elevation of Privilege (Authorization)
- **Threat**: Developer role attempting to suppress critical security policies or modify organization settings.
  - **Mitigation**: Backend role-based access control (RBAC) middleware verifying roles (`OWNER`, `ADMIN`, `SECURITY_ENGINEER`, `DEVELOPER`, `VIEWER`). Administrative actions strictly restricted to `SECURITY_ENGINEER` or `ADMIN`/`OWNER`.

---

## 4. Untrusted Repository Code Execution Policy

> [!CAUTION]
> **Zero Untrusted Code Execution Principle**:
> Under no circumstances does ShipGuard execute build tools (`npm install`, `yarn install`, `pip install`, `mvn compile`, `gradle build`, `cargo build`) on user-submitted repositories.
>
> All dependency discovery, license classification, secret detection, and SBOM generation is performed strictly through **safe static analysis of manifest files, ASTs, and lockfiles** in ephemeral read-only sandboxes.
