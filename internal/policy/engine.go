package policy

import (
	"fmt"

	"github.com/shipguard/shipguard/pkg/models"
)

type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

func (e *Engine) Evaluate(
	policy *models.Policy,
	riskScore int,
	vulns []*models.VulnerabilityFinding,
	secrets []*models.SecretFinding,
	licenses []*models.LicenseFinding,
	isPR bool,
) *models.PolicyEvaluationResult {
	if policy == nil {
		return &models.PolicyEvaluationResult{
			Status:     models.PolicyPass,
			Violations: []string{},
			Warnings:   []string{},
		}
	}

	var violations []string
	var warnings []string

	// 1. Evaluate Vulnerabilities
	critCount := 0
	highCount := 0

	for _, v := range vulns {
		if v.Status != models.FindingStatusOpen {
			continue // Suppressed or resolved findings do not block policies
		}

		if isPR && policy.FailOnlyOnNewFindings && !v.IsNewInPR {
			continue // Existing baseline findings ignored in PR if policy allows
		}

		if v.Severity == models.SeverityCritical {
			critCount++
		} else if v.Severity == models.SeverityHigh {
			highCount++
		}
	}

	if policy.FailOnCritical && critCount > 0 {
		violations = append(violations, fmt.Sprintf("Found %d open Critical severity vulnerabilities (policy prohibits any critical vulnerabilities)", critCount))
	}

	if highCount > policy.MaxHighAllowed {
		violations = append(violations, fmt.Sprintf("Found %d open High severity vulnerabilities (policy maximum allowed is %d)", highCount, policy.MaxHighAllowed))
	}

	// 2. Evaluate Secrets
	openSecretsCount := 0
	for _, s := range secrets {
		if s.Status == models.FindingStatusOpen {
			if isPR && policy.FailOnlyOnNewFindings && !s.IsNewInPR {
				continue
			}
			openSecretsCount++
		}
	}

	if policy.FailOnSecrets && openSecretsCount > 0 {
		violations = append(violations, fmt.Sprintf("Detected %d exposed secrets or credentials in codebase", openSecretsCount))
	}

	// 3. Evaluate Licenses
	forbiddenLicenseCount := 0
	unknownLicenseCount := 0

	for _, l := range licenses {
		if l.Category == models.LicenseForbidden {
			forbiddenLicenseCount++
			violations = append(violations, fmt.Sprintf("Package %s contains forbidden copyleft license: %s", l.PackageName, l.SPDXID))
		} else if l.Category == models.LicenseUnknown {
			unknownLicenseCount++
		}
	}

	if policy.WarnOnUnknownLicense && unknownLicenseCount > 0 {
		warnings = append(warnings, fmt.Sprintf("%d packages have unknown or unclassified software licenses", unknownLicenseCount))
	}

	// 4. Evaluate Overall Risk Score
	if policy.MaxRiskScore > 0 && riskScore > policy.MaxRiskScore {
		violations = append(violations, fmt.Sprintf("Calculated repository risk score of %d exceeds policy threshold of %d", riskScore, policy.MaxRiskScore))
	}

	// Determine final outcome
	status := models.PolicyPass
	if len(violations) > 0 {
		status = models.PolicyFail
	} else if len(warnings) > 0 {
		status = models.PolicyWarn
	}

	return &models.PolicyEvaluationResult{
		Status:     status,
		PolicyID:   policy.ID,
		PolicyName: policy.Name,
		Violations: violations,
		Warnings:   warnings,
	}
}
