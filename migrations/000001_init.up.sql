-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Organizations
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Users
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    avatar_url TEXT,
    password_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Memberships (RBAC)
CREATE TABLE IF NOT EXISTS memberships (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(50) NOT NULL DEFAULT 'DEVELOPER',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_memberships_org ON memberships(organization_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id);

-- GitHub Installations
CREATE TABLE IF NOT EXISTS github_installations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id BIGINT NOT NULL UNIQUE,
    account_name VARCHAR(255) NOT NULL,
    account_type VARCHAR(50) NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    permissions JSONB NOT NULL DEFAULT '{}',
    events JSONB NOT NULL DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_gh_installations_org ON github_installations(organization_id);

-- Repositories
CREATE TABLE IF NOT EXISTS repositories (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    installation_id BIGINT NOT NULL,
    github_repository_id BIGINT NOT NULL,
    owner VARCHAR(255) NOT NULL,
    name VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    default_branch VARCHAR(100) NOT NULL DEFAULT 'main',
    visibility VARCHAR(50) NOT NULL DEFAULT 'private',
    language VARCHAR(100),
    archived BOOLEAN NOT NULL DEFAULT FALSE,
    last_commit_sha VARCHAR(100),
    last_scan_at TIMESTAMPTZ,
    risk_score INT NOT NULL DEFAULT 0,
    risk_grade VARCHAR(5) NOT NULL DEFAULT 'A',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, full_name)
);
CREATE INDEX IF NOT EXISTS idx_repositories_org ON repositories(organization_id);
CREATE INDEX IF NOT EXISTS idx_repositories_risk ON repositories(risk_score);
CREATE INDEX IF NOT EXISTS idx_repositories_gh_id ON repositories(github_repository_id);

-- Scans
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    commit_sha VARCHAR(100) NOT NULL,
    branch VARCHAR(100) NOT NULL,
    trigger VARCHAR(50) NOT NULL DEFAULT 'MANUAL',
    triggered_by VARCHAR(255),
    pull_request_num INT,
    status VARCHAR(50) NOT NULL DEFAULT 'QUEUED',
    progress INT NOT NULL DEFAULT 0,
    current_step VARCHAR(100),
    error_message TEXT,
    risk_score INT NOT NULL DEFAULT 0,
    risk_grade VARCHAR(5) NOT NULL DEFAULT 'A',
    policy_status VARCHAR(50) NOT NULL DEFAULT 'PASS',
    queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    duration_ms BIGINT DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_org ON scans(organization_id);
CREATE INDEX IF NOT EXISTS idx_scans_repo ON scans(repository_id);
CREATE INDEX IF NOT EXISTS idx_scans_commit ON scans(commit_sha);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

-- Dependencies
CREATE TABLE IF NOT EXISTS dependencies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ecosystem VARCHAR(50) NOT NULL,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(100) NOT NULL,
    scope VARCHAR(50) NOT NULL DEFAULT 'DIRECT',
    package_url TEXT NOT NULL,
    licenses JSONB NOT NULL DEFAULT '[]',
    source_file VARCHAR(255) NOT NULL,
    dep_graph JSONB DEFAULT '[]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_dependencies_scan ON dependencies(scan_id);
CREATE INDEX IF NOT EXISTS idx_dependencies_repo ON dependencies(repository_id);
CREATE INDEX IF NOT EXISTS idx_dependencies_org ON dependencies(organization_id);
CREATE INDEX IF NOT EXISTS idx_dependencies_purl ON dependencies(package_url);

-- Vulnerability Findings
CREATE TABLE IF NOT EXISTS vulnerability_findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_name VARCHAR(255) NOT NULL,
    installed_version VARCHAR(100) NOT NULL,
    ecosystem VARCHAR(50) NOT NULL,
    package_url TEXT NOT NULL,
    vulnerability_id VARCHAR(100) NOT NULL,
    aliases JSONB NOT NULL DEFAULT '[]',
    severity VARCHAR(50) NOT NULL,
    cvss_score NUMERIC(4, 1),
    cvss_vector TEXT,
    summary TEXT NOT NULL,
    description TEXT,
    affected_range TEXT,
    fixed_version VARCHAR(100),
    source VARCHAR(50) NOT NULL DEFAULT 'OSV',
    status VARCHAR(50) NOT NULL DEFAULT 'OPEN',
    fingerprint VARCHAR(64) NOT NULL,
    is_new_in_pr BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulnerability_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_repo ON vulnerability_findings(repository_id);
CREATE INDEX IF NOT EXISTS idx_vulns_org ON vulnerability_findings(organization_id);
CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerability_findings(severity);
CREATE INDEX IF NOT EXISTS idx_vulns_fingerprint ON vulnerability_findings(fingerprint);

-- Secret Findings (No raw secrets!)
CREATE TABLE IF NOT EXISTS secret_findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id VARCHAR(100) NOT NULL,
    description TEXT NOT NULL,
    file VARCHAR(500) NOT NULL,
    start_line INT NOT NULL,
    end_line INT NOT NULL,
    commit_sha VARCHAR(100),
    author VARCHAR(255),
    fingerprint VARCHAR(64) NOT NULL,
    redacted_value VARCHAR(255) NOT NULL,
    entropy NUMERIC(6, 3),
    status VARCHAR(50) NOT NULL DEFAULT 'OPEN',
    is_new_in_pr BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_secrets_scan ON secret_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_secrets_repo ON secret_findings(repository_id);
CREATE INDEX IF NOT EXISTS idx_secrets_org ON secret_findings(organization_id);
CREATE INDEX IF NOT EXISTS idx_secrets_fingerprint ON secret_findings(fingerprint);

-- License Findings
CREATE TABLE IF NOT EXISTS license_findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_name VARCHAR(255) NOT NULL,
    package_version VARCHAR(100) NOT NULL,
    package_url TEXT NOT NULL,
    spdx_id VARCHAR(100) NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'UNKNOWN',
    source_file VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_licenses_scan ON license_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_licenses_repo ON license_findings(repository_id);
CREATE INDEX IF NOT EXISTS idx_licenses_org ON license_findings(organization_id);

-- Policies
CREATE TABLE IF NOT EXISTS policies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    fail_on_critical BOOLEAN NOT NULL DEFAULT TRUE,
    max_high_allowed INT NOT NULL DEFAULT 0,
    fail_on_secrets BOOLEAN NOT NULL DEFAULT TRUE,
    fail_on_forbidden_licenses BOOLEAN NOT NULL DEFAULT TRUE,
    max_risk_score INT NOT NULL DEFAULT 70,
    warn_on_unknown_license BOOLEAN NOT NULL DEFAULT TRUE,
    fail_only_on_new_findings BOOLEAN NOT NULL DEFAULT TRUE,
    allowed_licenses JSONB NOT NULL DEFAULT '["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"]',
    forbidden_licenses JSONB NOT NULL DEFAULT '["GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"]',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_policies_org ON policies(organization_id);

-- Policy Evaluations
CREATE TABLE IF NOT EXISTS policy_evaluations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    status VARCHAR(50) NOT NULL, -- PASS, WARN, FAIL
    violations JSONB NOT NULL DEFAULT '[]',
    warnings JSONB NOT NULL DEFAULT '[]',
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_policy_evals_scan ON policy_evaluations(scan_id);

-- Finding Suppressions
CREATE TABLE IF NOT EXISTS finding_suppressions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL,
    finding_type VARCHAR(50) NOT NULL,
    reason TEXT NOT NULL,
    suppressed_by VARCHAR(255) NOT NULL,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_suppressions_org ON finding_suppressions(organization_id);
CREATE INDEX IF NOT EXISTS idx_suppressions_finding ON finding_suppressions(finding_id);

-- SBOM Artifacts
CREATE TABLE IF NOT EXISTS sbom_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(50) NOT NULL, -- CycloneDX-JSON-1.5, SPDX-JSON-2.3
    storage_key TEXT NOT NULL,
    sha256_checksum VARCHAR(64) NOT NULL,
    component_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sboms_scan ON sbom_artifacts(scan_id);

-- Reports
CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    report_type VARCHAR(50) NOT NULL, -- PDF, JSON
    storage_key TEXT NOT NULL,
    sha256_checksum VARCHAR(64) NOT NULL,
    schema_version INT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_scan ON reports(scan_id);
CREATE INDEX IF NOT EXISTS idx_reports_org ON reports(organization_id);

-- Webhook Events (for idempotency and replay protection)
CREATE TABLE IF NOT EXISTS webhook_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    delivery_id VARCHAR(255) NOT NULL UNIQUE,
    event_type VARCHAR(100) NOT NULL,
    payload JSONB NOT NULL,
    processed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_webhook_delivery ON webhook_events(delivery_id);

-- Audit Logs (Immutable)
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(100) NOT NULL,
    resource_id VARCHAR(255) NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}',
    ip_address VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_org ON audit_logs(organization_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
