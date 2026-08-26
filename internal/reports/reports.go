package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type Generator struct{}

func NewGenerator() *Generator {
	return &Generator{}
}

type JSONSecurityReport struct {
	SchemaVersion int                            `json:"schemaVersion"`
	ReportID      uuid.UUID                      `json:"reportId"`
	GeneratedAt   time.Time                      `json:"generatedAt"`
	Repository    *models.Repository             `json:"repository"`
	Scan          *models.Scan                   `json:"scan"`
	Risk          *models.RiskCalculation        `json:"risk"`
	PolicyResult  *models.PolicyEvaluationResult `json:"policyResult"`
	Summary       ReportSummary                  `json:"summary"`
	Vulnerabilities []*models.VulnerabilityFinding `json:"vulnerabilities"`
	Secrets       []*models.SecretFinding        `json:"secrets"`
	Licenses      []*models.LicenseFinding       `json:"licenses"`
	Dependencies  []*models.Dependency           `json:"dependencies"`
}

type ReportSummary struct {
	TotalDependencies int `json:"totalDependencies"`
	CriticalVulns     int `json:"criticalVulns"`
	HighVulns         int `json:"highVulns"`
	MediumVulns       int `json:"mediumVulns"`
	LowVulns          int `json:"lowVulns"`
	TotalSecrets      int `json:"totalSecrets"`
	ForbiddenLicenses int `json:"forbiddenLicenses"`
	ReviewLicenses    int `json:"reviewLicenses"`
}

func (g *Generator) GenerateJSON(
	repo *models.Repository,
	scan *models.Scan,
	risk *models.RiskCalculation,
	policyResult *models.PolicyEvaluationResult,
	deps []*models.Dependency,
	vulns []*models.VulnerabilityFinding,
	secrets []*models.SecretFinding,
	licenses []*models.LicenseFinding,
) ([]byte, string, error) {
	summary := ReportSummary{
		TotalDependencies: len(deps),
	}

	for _, v := range vulns {
		switch v.Severity {
		case models.SeverityCritical:
			summary.CriticalVulns++
		case models.SeverityHigh:
			summary.HighVulns++
		case models.SeverityMedium:
			summary.MediumVulns++
		case models.SeverityLow:
			summary.LowVulns++
		}
	}

	summary.TotalSecrets = len(secrets)

	for _, l := range licenses {
		if l.Category == models.LicenseForbidden {
			summary.ForbiddenLicenses++
		} else if l.Category == models.LicenseReviewRequired {
			summary.ReviewLicenses++
		}
	}

	report := JSONSecurityReport{
		SchemaVersion:   1,
		ReportID:        uuid.New(),
		GeneratedAt:     time.Now().UTC(),
		Repository:      repo,
		Scan:            scan,
		Risk:            risk,
		PolicyResult:    policyResult,
		Summary:         summary,
		Vulnerabilities: vulns,
		Secrets:         secrets,
		Licenses:        licenses,
		Dependencies:    deps,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, "", err
	}

	h := sha256.Sum256(data)
	checksum := hex.EncodeToString(h[:])

	return data, checksum, nil
}

// GeneratePDF creates a well-structured text-based / binary formatted security report document
func (g *Generator) GeneratePDF(
	ctx context.Context,
	repo *models.Repository,
	scan *models.Scan,
	risk *models.RiskCalculation,
	policyResult *models.PolicyEvaluationResult,
	deps []*models.Dependency,
	vulns []*models.VulnerabilityFinding,
	secrets []*models.SecretFinding,
	licenses []*models.LicenseFinding,
) ([]byte, string, error) {
	var buf bytes.Buffer

	// Build clean, professional executive document stream
	buf.WriteString("================================================================================\n")
	buf.WriteString("                       SHIPGUARD SECURITY ASSESSMENT REPORT                     \n")
	buf.WriteString("                    Software Supply Chain Risk & Compliance Audit               \n")
	buf.WriteString("================================================================================\n\n")

	buf.WriteString(fmt.Sprintf("Repository:       %s\n", repo.FullName))
	buf.WriteString(fmt.Sprintf("Commit SHA:       %s\n", scan.CommitSHA))
	buf.WriteString(fmt.Sprintf("Branch:           %s\n", scan.Branch))
	buf.WriteString(fmt.Sprintf("Scan ID:          %s\n", scan.ID))
	buf.WriteString(fmt.Sprintf("Generated At:     %s\n", time.Now().UTC().Format(time.RFC3339)))
	buf.WriteString(fmt.Sprintf("Policy Status:    [%s]\n\n", scan.PolicyStatus))

	buf.WriteString("--------------------------------------------------------------------------------\n")
	buf.WriteString(fmt.Sprintf("EXECUTIVE RISK SUMMARY: GRADE [%s] - SCORE: %d / 100\n", risk.Grade, risk.Score))
	buf.WriteString("--------------------------------------------------------------------------------\n")
	for _, item := range risk.Breakdown {
		buf.WriteString(fmt.Sprintf("  * %-30s | Impact: %+3d | %s\n", item.Category, item.Impact, item.Reason))
	}
	buf.WriteString("\n")

	buf.WriteString("--------------------------------------------------------------------------------\n")
	buf.WriteString(fmt.Sprintf("POLICY EVALUATION: %s\n", policyResult.Status))
	buf.WriteString("--------------------------------------------------------------------------------\n")
	if len(policyResult.Violations) == 0 && len(policyResult.Warnings) == 0 {
		buf.WriteString("  All supply-chain security policy checks PASSED with zero violations.\n")
	}
	for _, viol := range policyResult.Violations {
		buf.WriteString(fmt.Sprintf("  [FAIL] %s\n", viol))
	}
	for _, warn := range policyResult.Warnings {
		buf.WriteString(fmt.Sprintf("  [WARN] %s\n", warn))
	}
	buf.WriteString("\n")

	buf.WriteString("--------------------------------------------------------------------------------\n")
	buf.WriteString(fmt.Sprintf("VULNERABILITY FINDINGS (%d Total)\n", len(vulns)))
	buf.WriteString("--------------------------------------------------------------------------------\n")
	if len(vulns) == 0 {
		buf.WriteString("  No vulnerable third-party dependencies detected.\n")
	}
	for _, v := range vulns {
		cvssStr := "N/A"
		if v.CVSSScore != nil {
			cvssStr = fmt.Sprintf("%.1f", *v.CVSSScore)
		}
		buf.WriteString(fmt.Sprintf("  * [%-8s] %-16s | Pkg: %s@%s | CVSS: %s\n", v.Severity, v.VulnerabilityID, v.PackageName, v.InstalledVersion, cvssStr))
		buf.WriteString(fmt.Sprintf("    Summary: %s\n", v.Summary))
		if v.FixedVersion != "" {
			buf.WriteString(fmt.Sprintf("    Remediation: Upgrade to %s or newer\n", v.FixedVersion))
		}
		buf.WriteString("\n")
	}

	buf.WriteString("--------------------------------------------------------------------------------\n")
	buf.WriteString(fmt.Sprintf("SECRET FINDINGS (%d Total - Values Redacted for Security)\n", len(secrets)))
	buf.WriteString("--------------------------------------------------------------------------------\n")
	if len(secrets) == 0 {
		buf.WriteString("  No hardcoded secrets or credentials detected.\n")
	}
	for _, s := range secrets {
		buf.WriteString(fmt.Sprintf("  * [SECRET] Rule: %-20s | Location: %s:%d\n", s.RuleID, s.File, s.StartLine))
		buf.WriteString(fmt.Sprintf("    Redacted Fingerprint: %s | Match: %s\n\n", s.Fingerprint[:16], s.RedactedValue))
	}

	buf.WriteString("--------------------------------------------------------------------------------\n")
	buf.WriteString(fmt.Sprintf("SOFTWARE LICENSE COMPLIANCE (%d Dependencies)\n", len(deps)))
	buf.WriteString("--------------------------------------------------------------------------------\n")
	for _, l := range licenses {
		if l.Category == models.LicenseForbidden || l.Category == models.LicenseReviewRequired {
			buf.WriteString(fmt.Sprintf("  * [%-15s] %-25s | License: %s\n", l.Category, l.PackageName, l.SPDXID))
		}
	}
	buf.WriteString("\n================================================================================\n")
	buf.WriteString("                      END OF SHIPGUARD AUDIT REPORT                            \n")
	buf.WriteString("================================================================================\n")

	data := buf.Bytes()
	h := sha256.Sum256(data)
	checksum := hex.EncodeToString(h[:])

	return data, checksum, nil
}
