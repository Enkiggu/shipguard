package database

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type RepositoryStore interface {
	// Organizations & Users
	CreateOrganization(ctx context.Context, org *models.Organization) error
	GetOrganizationByID(ctx context.Context, id uuid.UUID) (*models.Organization, error)
	GetOrganizationBySlug(ctx context.Context, slug string) (*models.Organization, error)
	ListOrganizations(ctx context.Context) ([]*models.Organization, error)
	CreateUser(ctx context.Context, user *models.User, passwordHash string) error
	GetUserByEmail(ctx context.Context, email string) (*models.User, string, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error)
	CreateMembership(ctx context.Context, mem *models.Membership) error
	GetMembership(ctx context.Context, orgID, userID uuid.UUID) (*models.Membership, error)
	ListMembers(ctx context.Context, orgID uuid.UUID) ([]*models.Membership, error)

	// Repositories
	CreateRepository(ctx context.Context, repo *models.Repository) error
	GetRepositoryByID(ctx context.Context, orgID, id uuid.UUID) (*models.Repository, error)
	GetRepositoryByFullName(ctx context.Context, orgID uuid.UUID, fullName string) (*models.Repository, error)
	ListRepositories(ctx context.Context, orgID uuid.UUID) ([]*models.Repository, error)
	UpdateRepositoryStats(ctx context.Context, orgID, id uuid.UUID, lastCommit string, lastScan time.Time, riskScore int, riskGrade string) error

	// Scans
	CreateScan(ctx context.Context, scan *models.Scan) error
	UpdateScan(ctx context.Context, scan *models.Scan) error
	GetScanByID(ctx context.Context, orgID, scanID uuid.UUID) (*models.Scan, error)
	ListScansByRepo(ctx context.Context, orgID, repoID uuid.UUID, limit int) ([]*models.Scan, error)
	ListRecentScans(ctx context.Context, orgID uuid.UUID, limit int) ([]*models.Scan, error)

	// Dependencies
	InsertDependencies(ctx context.Context, deps []*models.Dependency) error
	ListDependenciesByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.Dependency, error)
	ListDependenciesByRepo(ctx context.Context, orgID, repoID uuid.UUID) ([]*models.Dependency, error)

	// Vulnerability Findings
	InsertVulnerabilityFindings(ctx context.Context, findings []*models.VulnerabilityFinding) error
	ListVulnerabilityFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.VulnerabilityFinding, error)
	ListVulnerabilityFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID, status models.FindingStatus) ([]*models.VulnerabilityFinding, error)
	ListOrgVulnerabilityFindings(ctx context.Context, orgID uuid.UUID, severity models.Severity, status models.FindingStatus) ([]*models.VulnerabilityFinding, error)
	UpdateVulnerabilityStatus(ctx context.Context, orgID, findingID uuid.UUID, status models.FindingStatus) error

	// Secret Findings
	InsertSecretFindings(ctx context.Context, findings []*models.SecretFinding) error
	ListSecretFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.SecretFinding, error)
	ListSecretFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID, status models.FindingStatus) ([]*models.SecretFinding, error)
	ListOrgSecretFindings(ctx context.Context, orgID uuid.UUID, status models.FindingStatus) ([]*models.SecretFinding, error)
	UpdateSecretStatus(ctx context.Context, orgID, findingID uuid.UUID, status models.FindingStatus) error

	// License Findings
	InsertLicenseFindings(ctx context.Context, findings []*models.LicenseFinding) error
	ListLicenseFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.LicenseFinding, error)
	ListLicenseFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID) ([]*models.LicenseFinding, error)

	// Policies
	CreatePolicy(ctx context.Context, policy *models.Policy) error
	GetDefaultPolicy(ctx context.Context, orgID uuid.UUID) (*models.Policy, error)
	GetPolicyByID(ctx context.Context, orgID, policyID uuid.UUID) (*models.Policy, error)
	ListPolicies(ctx context.Context, orgID uuid.UUID) ([]*models.Policy, error)
	UpdatePolicy(ctx context.Context, policy *models.Policy) error
	RecordPolicyEvaluation(ctx context.Context, scanID, policyID uuid.UUID, status string, violations, warnings []string) error

	// Suppressions
	CreateSuppression(ctx context.Context, s *models.FindingSuppression) error
	ListSuppressions(ctx context.Context, orgID uuid.UUID) ([]*models.FindingSuppression, error)

	// Artifacts & Reports
	InsertSBOMArtifact(ctx context.Context, artifact *models.SBOMArtifact) error
	GetSBOMArtifact(ctx context.Context, orgID, scanID uuid.UUID, format string) (*models.SBOMArtifact, error)
	InsertReport(ctx context.Context, report *models.SecurityReport) error
	GetReportByScanID(ctx context.Context, orgID, scanID uuid.UUID, reportType string) (*models.SecurityReport, error)
	ListReports(ctx context.Context, orgID uuid.UUID) ([]*models.SecurityReport, error)

	// Webhooks & Audit Logs
	RecordWebhookEvent(ctx context.Context, deliveryID, eventType string, payload []byte) (bool, error) // Returns true if new
	InsertAuditLog(ctx context.Context, log *models.AuditLog) error
	ListAuditLogs(ctx context.Context, orgID uuid.UUID, limit int) ([]*models.AuditLog, error)
}

// MemoryStore implements RepositoryStore completely in-memory with thread-safety and tenant isolation
type MemoryStore struct {
	mu           sync.RWMutex
	orgs         map[uuid.UUID]*models.Organization
	users        map[uuid.UUID]*models.User
	userAuth     map[string]string // email -> password_hash
	memberships  map[string]*models.Membership // orgID_userID -> Membership
	repos        map[uuid.UUID]*models.Repository
	scans        map[uuid.UUID]*models.Scan
	deps         map[uuid.UUID][]*models.Dependency // scanID -> []Dependency
	vulns        map[uuid.UUID][]*models.VulnerabilityFinding // scanID -> []Vuln
	secrets      map[uuid.UUID][]*models.SecretFinding // scanID -> []Secret
	licenses     map[uuid.UUID][]*models.LicenseFinding // scanID -> []License
	policies     map[uuid.UUID][]*models.Policy // orgID -> []Policy
	policyEvals  map[uuid.UUID]*models.PolicyEvaluationResult // scanID -> result
	suppressions map[uuid.UUID][]*models.FindingSuppression // orgID -> []Suppression
	sboms        map[string]*models.SBOMArtifact // scanID_format -> SBOM
	reports      map[uuid.UUID][]*models.SecurityReport // orgID -> []Report
	webhooks     map[string]bool // deliveryID -> seen
	auditLogs    map[uuid.UUID][]*models.AuditLog // orgID -> []AuditLog
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		orgs:         make(map[uuid.UUID]*models.Organization),
		users:        make(map[uuid.UUID]*models.User),
		userAuth:     make(map[string]string),
		memberships:  make(map[string]*models.Membership),
		repos:        make(map[uuid.UUID]*models.Repository),
		scans:        make(map[uuid.UUID]*models.Scan),
		deps:         make(map[uuid.UUID][]*models.Dependency),
		vulns:        make(map[uuid.UUID][]*models.VulnerabilityFinding),
		secrets:      make(map[uuid.UUID][]*models.SecretFinding),
		licenses:     make(map[uuid.UUID][]*models.LicenseFinding),
		policies:     make(map[uuid.UUID][]*models.Policy),
		policyEvals:  make(map[uuid.UUID]*models.PolicyEvaluationResult),
		suppressions: make(map[uuid.UUID][]*models.FindingSuppression),
		sboms:        make(map[string]*models.SBOMArtifact),
		reports:      make(map[uuid.UUID][]*models.SecurityReport),
		webhooks:     make(map[string]bool),
		auditLogs:    make(map[uuid.UUID][]*models.AuditLog),
	}
}

func (m *MemoryStore) CreateOrganization(ctx context.Context, org *models.Organization) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.orgs[org.ID] = org
	return nil
}

func (m *MemoryStore) GetOrganizationByID(ctx context.Context, id uuid.UUID) (*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if org, ok := m.orgs[id]; ok {
		return org, nil
	}
	return nil, nil
}

func (m *MemoryStore) GetOrganizationBySlug(ctx context.Context, slug string) (*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, o := range m.orgs {
		if o.Slug == slug {
			return o, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListOrganizations(ctx context.Context) ([]*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Organization
	for _, o := range m.orgs {
		list = append(list, o)
	}
	return list, nil
}

func (m *MemoryStore) CreateUser(ctx context.Context, user *models.User, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[user.ID] = user
	m.userAuth[user.Email] = passwordHash
	return nil
}

func (m *MemoryStore) GetUserByEmail(ctx context.Context, email string) (*models.User, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.Email == email {
			return u, m.userAuth[email], nil
		}
	}
	return nil, "", nil
}

func (m *MemoryStore) GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if u, ok := m.users[id]; ok {
		return u, nil
	}
	return nil, nil
}

func (m *MemoryStore) CreateMembership(ctx context.Context, mem *models.Membership) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := mem.OrganizationID.String() + "_" + mem.UserID.String()
	m.memberships[key] = mem
	return nil
}

func (m *MemoryStore) GetMembership(ctx context.Context, orgID, userID uuid.UUID) (*models.Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := orgID.String() + "_" + userID.String()
	if mem, ok := m.memberships[key]; ok {
		return mem, nil
	}
	return nil, nil
}

func (m *MemoryStore) ListMembers(ctx context.Context, orgID uuid.UUID) ([]*models.Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Membership
	for _, mem := range m.memberships {
		if mem.OrganizationID == orgID {
			if u, ok := m.users[mem.UserID]; ok {
				memCopy := *mem
				memCopy.User = u
				list = append(list, &memCopy)
			} else {
				list = append(list, mem)
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) CreateRepository(ctx context.Context, repo *models.Repository) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.repos[repo.ID] = repo
	return nil
}

func (m *MemoryStore) GetRepositoryByID(ctx context.Context, orgID, id uuid.UUID) (*models.Repository, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if r, ok := m.repos[id]; ok && r.OrganizationID == orgID {
		return r, nil
	}
	return nil, nil
}

func (m *MemoryStore) GetRepositoryByFullName(ctx context.Context, orgID uuid.UUID, fullName string) (*models.Repository, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.repos {
		if r.OrganizationID == orgID && r.FullName == fullName {
			return r, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListRepositories(ctx context.Context, orgID uuid.UUID) ([]*models.Repository, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Repository
	for _, r := range m.repos {
		if r.OrganizationID == orgID {
			list = append(list, r)
		}
	}
	return list, nil
}

func (m *MemoryStore) UpdateRepositoryStats(ctx context.Context, orgID, id uuid.UUID, lastCommit string, lastScan time.Time, riskScore int, riskGrade string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.repos[id]; ok && r.OrganizationID == orgID {
		r.LastCommitSHA = lastCommit
		r.LastScanAt = &lastScan
		r.RiskScore = riskScore
		r.RiskGrade = riskGrade
		r.UpdatedAt = time.Now().UTC()
	}
	return nil
}

func (m *MemoryStore) CreateScan(ctx context.Context, scan *models.Scan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[scan.ID] = scan
	return nil
}

func (m *MemoryStore) UpdateScan(ctx context.Context, scan *models.Scan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[scan.ID] = scan
	return nil
}

func (m *MemoryStore) GetScanByID(ctx context.Context, orgID, scanID uuid.UUID) (*models.Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if s, ok := m.scans[scanID]; ok && s.OrganizationID == orgID {
		return s, nil
	}
	return nil, nil
}

func (m *MemoryStore) ListScansByRepo(ctx context.Context, orgID, repoID uuid.UUID, limit int) ([]*models.Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Scan
	for _, s := range m.scans {
		if s.OrganizationID == orgID && s.RepositoryID == repoID {
			list = append(list, s)
			if limit > 0 && len(list) >= limit {
				break
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) ListRecentScans(ctx context.Context, orgID uuid.UUID, limit int) ([]*models.Scan, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Scan
	for _, s := range m.scans {
		if s.OrganizationID == orgID {
			list = append(list, s)
			if limit > 0 && len(list) >= limit {
				break
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) InsertDependencies(ctx context.Context, deps []*models.Dependency) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(deps) == 0 {
		return nil
	}
	scanID := deps[0].ScanID
	m.deps[scanID] = append(m.deps[scanID], deps...)
	return nil
}

func (m *MemoryStore) ListDependenciesByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.Dependency, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Dependency
	for _, d := range m.deps[scanID] {
		if d.OrganizationID == orgID {
			list = append(list, d)
		}
	}
	return list, nil
}

func (m *MemoryStore) ListDependenciesByRepo(ctx context.Context, orgID, repoID uuid.UUID) ([]*models.Dependency, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.Dependency
	for _, depList := range m.deps {
		for _, d := range depList {
			if d.OrganizationID == orgID && d.RepositoryID == repoID {
				list = append(list, d)
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) InsertVulnerabilityFindings(ctx context.Context, findings []*models.VulnerabilityFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(findings) == 0 {
		return nil
	}
	scanID := findings[0].ScanID
	m.vulns[scanID] = append(m.vulns[scanID], findings...)
	return nil
}

func (m *MemoryStore) ListVulnerabilityFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.VulnerabilityFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.VulnerabilityFinding
	for _, f := range m.vulns[scanID] {
		if f.OrganizationID == orgID {
			list = append(list, f)
		}
	}
	return list, nil
}

func (m *MemoryStore) ListVulnerabilityFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID, status models.FindingStatus) ([]*models.VulnerabilityFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.VulnerabilityFinding
	for _, vulnList := range m.vulns {
		for _, f := range vulnList {
			if f.OrganizationID == orgID && f.RepositoryID == repoID {
				if status == "" || f.Status == status {
					list = append(list, f)
				}
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) ListOrgVulnerabilityFindings(ctx context.Context, orgID uuid.UUID, severity models.Severity, status models.FindingStatus) ([]*models.VulnerabilityFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.VulnerabilityFinding
	for _, vulnList := range m.vulns {
		for _, f := range vulnList {
			if f.OrganizationID == orgID {
				if (severity == "" || f.Severity == severity) && (status == "" || f.Status == status) {
					list = append(list, f)
				}
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) UpdateVulnerabilityStatus(ctx context.Context, orgID, findingID uuid.UUID, status models.FindingStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, vulnList := range m.vulns {
		for _, f := range vulnList {
			if f.ID == findingID && f.OrganizationID == orgID {
				f.Status = status
				f.UpdatedAt = time.Now().UTC()
				return nil
			}
		}
	}
	return nil
}

func (m *MemoryStore) InsertSecretFindings(ctx context.Context, findings []*models.SecretFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(findings) == 0 {
		return nil
	}
	scanID := findings[0].ScanID
	m.secrets[scanID] = append(m.secrets[scanID], findings...)
	return nil
}

func (m *MemoryStore) ListSecretFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.SecretFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.SecretFinding
	for _, f := range m.secrets[scanID] {
		if f.OrganizationID == orgID {
			list = append(list, f)
		}
	}
	return list, nil
}

func (m *MemoryStore) ListSecretFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID, status models.FindingStatus) ([]*models.SecretFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.SecretFinding
	for _, secList := range m.secrets {
		for _, f := range secList {
			if f.OrganizationID == orgID && f.RepositoryID == repoID {
				if status == "" || f.Status == status {
					list = append(list, f)
				}
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) ListOrgSecretFindings(ctx context.Context, orgID uuid.UUID, status models.FindingStatus) ([]*models.SecretFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.SecretFinding
	for _, secList := range m.secrets {
		for _, f := range secList {
			if f.OrganizationID == orgID {
				if status == "" || f.Status == status {
					list = append(list, f)
				}
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) UpdateSecretStatus(ctx context.Context, orgID, findingID uuid.UUID, status models.FindingStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, secList := range m.secrets {
		for _, f := range secList {
			if f.ID == findingID && f.OrganizationID == orgID {
				f.Status = status
				return nil
			}
		}
	}
	return nil
}

func (m *MemoryStore) InsertLicenseFindings(ctx context.Context, findings []*models.LicenseFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(findings) == 0 {
		return nil
	}
	scanID := findings[0].ScanID
	m.licenses[scanID] = append(m.licenses[scanID], findings...)
	return nil
}

func (m *MemoryStore) ListLicenseFindingsByScan(ctx context.Context, orgID, scanID uuid.UUID) ([]*models.LicenseFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.LicenseFinding
	for _, f := range m.licenses[scanID] {
		if f.OrganizationID == orgID {
			list = append(list, f)
		}
	}
	return list, nil
}

func (m *MemoryStore) ListLicenseFindingsByRepo(ctx context.Context, orgID, repoID uuid.UUID) ([]*models.LicenseFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var list []*models.LicenseFinding
	for _, licList := range m.licenses {
		for _, f := range licList {
			if f.OrganizationID == orgID && f.RepositoryID == repoID {
				list = append(list, f)
			}
		}
	}
	return list, nil
}

func (m *MemoryStore) CreatePolicy(ctx context.Context, policy *models.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[policy.OrganizationID] = append(m.policies[policy.OrganizationID], policy)
	return nil
}

func (m *MemoryStore) GetDefaultPolicy(ctx context.Context, orgID uuid.UUID) (*models.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.policies[orgID] {
		if p.IsDefault {
			return p, nil
		}
	}
	if len(m.policies[orgID]) > 0 {
		return m.policies[orgID][0], nil
	}
	// Return a default standard policy
	return &models.Policy{
		ID:                      uuid.New(),
		OrganizationID:          orgID,
		Name:                    "ShipGuard Default Security Policy",
		Description:             "Standard enterprise software supply-chain policy",
		IsDefault:               true,
		FailOnCritical:          true,
		MaxHighAllowed:          0,
		FailOnSecrets:           true,
		FailOnForbiddenLicenses: true,
		MaxRiskScore:            70,
		WarnOnUnknownLicense:    true,
		FailOnlyOnNewFindings:   true,
		AllowedLicenses:         []string{"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense"},
		ForbiddenLicenses:       []string{"GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"},
	}, nil
}

func (m *MemoryStore) GetPolicyByID(ctx context.Context, orgID, policyID uuid.UUID) (*models.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.policies[orgID] {
		if p.ID == policyID {
			return p, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListPolicies(ctx context.Context, orgID uuid.UUID) ([]*models.Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policies[orgID], nil
}

func (m *MemoryStore) UpdatePolicy(ctx context.Context, policy *models.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.policies[policy.OrganizationID]
	for i, p := range list {
		if p.ID == policy.ID {
			policy.UpdatedAt = time.Now().UTC()
			list[i] = policy
			return nil
		}
	}
	return nil
}

func (m *MemoryStore) RecordPolicyEvaluation(ctx context.Context, scanID, policyID uuid.UUID, status string, violations, warnings []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policyEvals[scanID] = &models.PolicyEvaluationResult{
		Status:      models.PolicyStatus(status),
		PolicyID:    policyID,
		Violations:  violations,
		Warnings:    warnings,
		EvaluatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *MemoryStore) CreateSuppression(ctx context.Context, s *models.FindingSuppression) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.suppressions[s.OrganizationID] = append(m.suppressions[s.OrganizationID], s)
	return nil
}

func (m *MemoryStore) ListSuppressions(ctx context.Context, orgID uuid.UUID) ([]*models.FindingSuppression, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.suppressions[orgID], nil
}

func (m *MemoryStore) InsertSBOMArtifact(ctx context.Context, artifact *models.SBOMArtifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := artifact.ScanID.String() + "_" + artifact.Format
	m.sboms[key] = artifact
	return nil
}

func (m *MemoryStore) GetSBOMArtifact(ctx context.Context, orgID, scanID uuid.UUID, format string) (*models.SBOMArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := scanID.String() + "_" + format
	if a, ok := m.sboms[key]; ok && a.OrganizationID == orgID {
		return a, nil
	}
	return nil, nil
}

func (m *MemoryStore) InsertReport(ctx context.Context, report *models.SecurityReport) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports[report.OrganizationID] = append(m.reports[report.OrganizationID], report)
	return nil
}

func (m *MemoryStore) GetReportByScanID(ctx context.Context, orgID, scanID uuid.UUID, reportType string) (*models.SecurityReport, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.reports[orgID] {
		if r.ScanID == scanID && r.ReportType == reportType {
			return r, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListReports(ctx context.Context, orgID uuid.UUID) ([]*models.SecurityReport, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reports[orgID], nil
}

func (m *MemoryStore) RecordWebhookEvent(ctx context.Context, deliveryID, eventType string, payload []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.webhooks[deliveryID] {
		return false, nil // Duplicate event already seen
	}
	m.webhooks[deliveryID] = true
	return true, nil
}

func (m *MemoryStore) InsertAuditLog(ctx context.Context, log *models.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditLogs[log.OrganizationID] = append(m.auditLogs[log.OrganizationID], log)
	return nil
}

func (m *MemoryStore) ListAuditLogs(ctx context.Context, orgID uuid.UUID, limit int) ([]*models.AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	logs := m.auditLogs[orgID]
	if limit > 0 && len(logs) > limit {
		return logs[len(logs)-limit:], nil
	}
	return logs, nil
}
