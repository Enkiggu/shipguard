package models

import (
	"time"

	"github.com/google/uuid"
)

type Role string

const (
	RoleOwner            Role = "OWNER"
	RoleAdmin            Role = "ADMIN"
	RoleSecurityEngineer Role = "SECURITY_ENGINEER"
	RoleDeveloper        Role = "DEVELOPER"
	RoleViewer           Role = "VIEWER"
)

type Organization struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type User struct {
	ID        uuid.UUID `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	AvatarURL string    `json:"avatarUrl,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Membership struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organizationId"`
	UserID         uuid.UUID `json:"userId"`
	Role           Role      `json:"role"`
	CreatedAt      time.Time `json:"createdAt"`
	User           *User     `json:"user,omitempty"`
}

type GitHubInstallation struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organizationId"`
	InstallationID int64     `json:"installationId"`
	AccountName    string    `json:"accountName"`
	AccountType    string    `json:"accountType"` // "User" or "Organization"
	TargetType     string    `json:"targetType"`
	Permissions    string    `json:"permissions"`
	Events         []string  `json:"events"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type Repository struct {
	ID                 uuid.UUID `json:"id"`
	OrganizationID     uuid.UUID `json:"organizationId"`
	InstallationID     int64     `json:"installationId"`
	GitHubRepositoryID int64     `json:"githubRepositoryId"`
	Owner              string    `json:"owner"`
	Name               string    `json:"name"`
	FullName           string    `json:"fullName"`
	DefaultBranch      string    `json:"defaultBranch"`
	Visibility         string    `json:"visibility"` // "public" or "private"
	Language           string    `json:"language"`
	Archived           bool      `json:"archived"`
	LastCommitSHA      string    `json:"lastCommitSha,omitempty"`
	LastScanAt         *time.Time `json:"lastScanAt,omitempty"`
	RiskScore          int       `json:"riskScore"`
	RiskGrade          string    `json:"riskGrade"` // "A", "B", "C", "D", "F"
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
}

type ScanStatus string

const (
	ScanStatusQueued                  ScanStatus = "QUEUED"
	ScanStatusCloning                 ScanStatus = "CLONING"
	ScanStatusAnalyzing               ScanStatus = "ANALYZING"
	ScanStatusGeneratingSBOM          ScanStatus = "GENERATING_SBOM"
	ScanStatusScanningVulnerabilities ScanStatus = "SCANNING_VULNERABILITIES"
	ScanStatusScanningSecrets         ScanStatus = "SCANNING_SECRETS"
	ScanStatusAnalyzingLicenses       ScanStatus = "ANALYZING_LICENSES"
	ScanStatusEvaluatingPolicies      ScanStatus = "EVALUATING_POLICIES"
	ScanStatusCalculatingRisk         ScanStatus = "CALCULATING_RISK"
	ScanStatusGeneratingReport        ScanStatus = "GENERATING_REPORT"
	ScanStatusCompleted               ScanStatus = "COMPLETED"
	ScanStatusFailed                  ScanStatus = "FAILED"
	ScanStatusCancelled               ScanStatus = "CANCELLED"
)

type ScanTrigger string

const (
	ScanTriggerPush        ScanTrigger = "PUSH"
	ScanTriggerPullRequest ScanTrigger = "PULL_REQUEST"
	ScanTriggerManual      ScanTrigger = "MANUAL"
	ScanTriggerSchedule    ScanTrigger = "SCHEDULE"
	ScanTriggerAPI         ScanTrigger = "API"
)

type Scan struct {
	ID             uuid.UUID   `json:"id"`
	OrganizationID uuid.UUID   `json:"organizationId"`
	RepositoryID   uuid.UUID   `json:"repositoryId"`
	CommitSHA      string      `json:"commitSha"`
	Branch         string      `json:"branch"`
	Trigger        ScanTrigger `json:"trigger"`
	TriggeredBy    string      `json:"triggeredBy,omitempty"`
	PullRequestNum int         `json:"pullRequestNum,omitempty"`
	Status         ScanStatus  `json:"status"`
	Progress       int         `json:"progress"` // 0 to 100
	CurrentStep    string      `json:"currentStep,omitempty"`
	ErrorMessage   string      `json:"errorMessage,omitempty"`
	RiskScore      int         `json:"riskScore"`
	RiskGrade      string      `json:"riskGrade"`
	PolicyStatus   string      `json:"policyStatus"` // "PASS", "WARN", "FAIL"
	QueuedAt       time.Time   `json:"queuedAt"`
	StartedAt      *time.Time  `json:"startedAt,omitempty"`
	CompletedAt    *time.Time  `json:"completedAt,omitempty"`
	DurationMs     int64       `json:"durationMs,omitempty"`
	Repository     *Repository `json:"repository,omitempty"`
}

type DependencyScope string

const (
	ScopeDirect     DependencyScope = "DIRECT"
	ScopeTransitive DependencyScope = "TRANSITIVE"
)

type Dependency struct {
	ID             uuid.UUID       `json:"id"`
	ScanID         uuid.UUID       `json:"scanId"`
	RepositoryID   uuid.UUID       `json:"repositoryId"`
	OrganizationID uuid.UUID       `json:"organizationId"`
	Ecosystem      string          `json:"ecosystem"` // npm, pypi, go, maven, cargo
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	Scope          DependencyScope `json:"scope"`
	PackageURL     string          `json:"packageUrl"` // pkg:npm/lodash@4.17.21
	Licenses       []string        `json:"licenses"`
	SourceFile     string          `json:"sourceFile"` // package.json, go.mod
	DepGraph       []string        `json:"depGraph,omitempty"` // Parent dependency IDs or names
	CreatedAt      time.Time       `json:"createdAt"`
}

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

type FindingStatus string

const (
	FindingStatusOpen          FindingStatus = "OPEN"
	FindingStatusAcknowledged   FindingStatus = "ACKNOWLEDGED"
	FindingStatusSuppressed     FindingStatus = "SUPPRESSED"
	FindingStatusResolved       FindingStatus = "RESOLVED"
	FindingStatusFalsePositive FindingStatus = "FALSE_POSITIVE"
)

type VulnerabilityFinding struct {
	ID               uuid.UUID     `json:"id"`
	OrganizationID   uuid.UUID     `json:"organizationId"`
	RepositoryID     uuid.UUID     `json:"repositoryId"`
	ScanID           uuid.UUID     `json:"scanId"`
	PackageName      string        `json:"packageName"`
	InstalledVersion string        `json:"installedVersion"`
	Ecosystem        string        `json:"ecosystem"`
	PackageURL       string        `json:"packageUrl"`
	VulnerabilityID  string        `json:"vulnerabilityId"` // CVE-2021-44228, GHSA-xxxx
	Aliases          []string      `json:"aliases"`
	Severity         Severity      `json:"severity"`
	CVSSScore        *float64      `json:"cvssScore,omitempty"`
	CVSSVector       string        `json:"cvssVector,omitempty"`
	Summary          string        `json:"summary"`
	Description      string        `json:"description,omitempty"`
	AffectedRange    string        `json:"affectedRange,omitempty"`
	FixedVersion     string        `json:"fixedVersion,omitempty"`
	Source           string        `json:"source"` // OSV, GHSA, NVD
	Status           FindingStatus `json:"status"`
	Fingerprint      string        `json:"fingerprint"` // Stable hash
	IsNewInPR        bool          `json:"isNewInPr,omitempty"`
	CreatedAt        time.Time     `json:"createdAt"`
	UpdatedAt        time.Time     `json:"updatedAt"`
}

type SecretFinding struct {
	ID             uuid.UUID     `json:"id"`
	OrganizationID uuid.UUID     `json:"organizationId"`
	RepositoryID   uuid.UUID     `json:"repositoryId"`
	ScanID         uuid.UUID     `json:"scanId"`
	RuleID         string        `json:"ruleId"` // aws-access-token, github-pat
	Description    string        `json:"description"`
	File           string        `json:"file"`
	StartLine      int           `json:"startLine"`
	EndLine        int           `json:"endLine"`
	CommitSHA      string        `json:"commitSha,omitempty"`
	Author         string        `json:"author,omitempty"`
	Fingerprint    string        `json:"fingerprint"` // Cryptographic SHA256 of normalized metadata
	RedactedValue  string        `json:"redactedValue"` // e.g. ghp_1234****************abcd
	Entropy        float64       `json:"entropy,omitempty"`
	Status         FindingStatus `json:"status"`
	IsNewInPR      bool          `json:"isNewInPr,omitempty"`
	CreatedAt      time.Time     `json:"createdAt"`
}

type LicenseCategory string

const (
	LicenseAllowed        LicenseCategory = "ALLOWED"
	LicenseReviewRequired LicenseCategory = "REVIEW_REQUIRED"
	LicenseForbidden      LicenseCategory = "FORBIDDEN"
	LicenseUnknown        LicenseCategory = "UNKNOWN"
)

type LicenseFinding struct {
	ID             uuid.UUID       `json:"id"`
	OrganizationID uuid.UUID       `json:"organizationId"`
	RepositoryID   uuid.UUID       `json:"repositoryId"`
	ScanID         uuid.UUID       `json:"scanId"`
	PackageName    string          `json:"packageName"`
	PackageVersion string          `json:"packageVersion"`
	PackageURL     string          `json:"packageUrl"`
	SPDXID         string          `json:"spdxId"` // e.g. MIT, Apache-2.0, GPL-3.0-only
	Category       LicenseCategory `json:"category"`
	SourceFile     string          `json:"sourceFile"`
	CreatedAt      time.Time       `json:"createdAt"`
}

type PolicyStatus string

const (
	PolicyPass PolicyStatus = "PASS"
	PolicyWarn PolicyStatus = "WARN"
	PolicyFail PolicyStatus = "FAIL"
)

type Policy struct {
	ID                      uuid.UUID `json:"id"`
	OrganizationID          uuid.UUID `json:"organizationId"`
	Name                    string    `json:"name"`
	Description             string    `json:"description"`
	IsDefault               bool      `json:"isDefault"`
	FailOnCritical          bool      `json:"failOnCritical"`
	MaxHighAllowed          int       `json:"maxHighAllowed"`
	FailOnSecrets           bool      `json:"failOnSecrets"`
	FailOnForbiddenLicenses bool      `json:"failOnForbiddenLicenses"`
	MaxRiskScore            int       `json:"maxRiskScore"`
	WarnOnUnknownLicense    bool      `json:"warnOnUnknownLicense"`
	FailOnlyOnNewFindings   bool      `json:"failOnlyOnNewFindings"` // For PRs
	AllowedLicenses         []string  `json:"allowedLicenses"`
	ForbiddenLicenses       []string  `json:"forbiddenLicenses"`
	CreatedAt               time.Time `json:"createdAt"`
	UpdatedAt               time.Time `json:"updatedAt"`
}

type PolicyEvaluationResult struct {
	Status      PolicyStatus `json:"status"`
	PolicyID    uuid.UUID    `json:"policyId"`
	PolicyName  string       `json:"policyName"`
	Violations  []string     `json:"violations"`
	Warnings    []string     `json:"warnings"`
	EvaluatedAt time.Time    `json:"evaluatedAt"`
}

type RiskBreakdownItem struct {
	Category    string `json:"category"`
	Impact      int    `json:"impact"` // e.g. +25 or -5
	Reason      string `json:"reason"`
	Count       int    `json:"count"`
}

type RiskCalculation struct {
	Score      int                 `json:"score"` // 0 to 100
	Grade      string              `json:"grade"` // A, B, C, D, F
	Breakdown  []RiskBreakdownItem `json:"breakdown"`
	Calculated time.Time           `json:"calculatedAt"`
}

type FindingSuppression struct {
	ID             uuid.UUID `json:"id"`
	OrganizationID uuid.UUID `json:"organizationId"`
	FindingID      uuid.UUID `json:"findingId"`
	FindingType    string    `json:"findingType"` // "VULNERABILITY" or "SECRET"
	Reason         string    `json:"reason"`
	SuppressedBy   string    `json:"suppressedBy"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

type SBOMArtifact struct {
	ID             uuid.UUID `json:"id"`
	ScanID         uuid.UUID `json:"scanId"`
	RepositoryID   uuid.UUID `json:"repositoryId"`
	OrganizationID uuid.UUID `json:"organizationId"`
	Format         string    `json:"format"` // "CycloneDX-JSON-1.5", "SPDX-JSON-2.3"
	StorageKey     string    `json:"storageKey"`
	SHA256Checksum string    `json:"sha256Checksum"`
	ComponentCount int       `json:"componentCount"`
	CreatedAt      time.Time `json:"createdAt"`
}

type SecurityReport struct {
	ID             uuid.UUID `json:"id"`
	ScanID         uuid.UUID `json:"scanId"`
	RepositoryID   uuid.UUID `json:"repositoryId"`
	OrganizationID uuid.UUID `json:"organizationId"`
	ReportType     string    `json:"reportType"` // "PDF", "JSON"
	StorageKey     string    `json:"storageKey"`
	SHA256Checksum string    `json:"sha256Checksum"`
	SchemaVersion  int       `json:"schemaVersion"`
	CreatedAt      time.Time `json:"createdAt"`
}

type AuditLog struct {
	ID             uuid.UUID              `json:"id"`
	OrganizationID uuid.UUID              `json:"organizationId"`
	Actor          string                 `json:"actor"`
	Action         string                 `json:"action"`
	ResourceType   string                 `json:"resourceType"`
	ResourceID     string                 `json:"resourceId"`
	Metadata       map[string]interface{} `json:"metadata,omitempty"`
	IPAddress      string                 `json:"ipAddress,omitempty"`
	CreatedAt      time.Time              `json:"createdAt"`
}

type ScanComparison struct {
	BaseScanID       uuid.UUID              `json:"baseScanId"`
	BaseCommitSHA    string                 `json:"baseCommitSha"`
	HeadScanID       uuid.UUID              `json:"headScanId"`
	HeadCommitSHA    string                 `json:"headCommitSha"`
	BaseRiskScore    int                    `json:"baseRiskScore"`
	HeadRiskScore    int                    `json:"headRiskScore"`
	NewVulns         []VulnerabilityFinding `json:"newVulns"`
	ResolvedVulns    []VulnerabilityFinding `json:"resolvedVulns"`
	ExistingVulns    []VulnerabilityFinding `json:"existingVulns"`
	NewSecrets       []SecretFinding        `json:"newSecrets"`
	ResolvedSecrets  []SecretFinding        `json:"resolvedSecrets"`
	LicenseChanges   []LicenseFinding       `json:"licenseChanges"`
}
