package risk

import (
	"fmt"
	"time"

	"github.com/shipguard/shipguard/pkg/models"
)

type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

func (e *Engine) CalculateRisk(
	vulns []*models.VulnerabilityFinding,
	secrets []*models.SecretFinding,
	licenses []*models.LicenseFinding,
) *models.RiskCalculation {
	totalScore := 0
	var breakdown []models.RiskBreakdownItem

	// 1. Vulnerability Risk
	critCount := 0
	highCount := 0
	medCount := 0
	lowCount := 0
	suppressedCount := 0

	for _, v := range vulns {
		if v.Status == models.FindingStatusSuppressed || v.Status == models.FindingStatusResolved {
			suppressedCount++
			continue
		}
		if v.Status != models.FindingStatusOpen {
			continue
		}

		switch v.Severity {
		case models.SeverityCritical:
			critCount++
		case models.SeverityHigh:
			highCount++
		case models.SeverityMedium:
			medCount++
		case models.SeverityLow:
			lowCount++
		}
	}

	if critCount > 0 {
		impact := critCount * 20
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Critical Vulnerabilities",
			Impact:   impact,
			Count:    critCount,
			Reason:   fmt.Sprintf("+20 per critical vulnerability (%d detected)", critCount),
		})
	}

	if highCount > 0 {
		impact := highCount * 8
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "High Vulnerabilities",
			Impact:   impact,
			Count:    highCount,
			Reason:   fmt.Sprintf("+8 per high vulnerability (%d detected)", highCount),
		})
	}

	if medCount > 0 {
		impact := medCount * 3
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Medium Vulnerabilities",
			Impact:   impact,
			Count:    medCount,
			Reason:   fmt.Sprintf("+3 per medium vulnerability (%d detected)", medCount),
		})
	}

	if lowCount > 0 {
		impact := lowCount * 1
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Low Vulnerabilities",
			Impact:   impact,
			Count:    lowCount,
			Reason:   fmt.Sprintf("+1 per low vulnerability (%d detected)", lowCount),
		})
	}

	// 2. Secret Findings Risk
	openSecrets := 0
	for _, s := range secrets {
		if s.Status == models.FindingStatusOpen {
			openSecrets++
		}
	}

	if openSecrets > 0 {
		impact := openSecrets * 25
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Exposed Secrets & Credentials",
			Impact:   impact,
			Count:    openSecrets,
			Reason:   fmt.Sprintf("+25 per exposed secret token or private key (%d detected)", openSecrets),
		})
	}

	// 3. License Compliance Risk
	forbiddenLicenses := 0
	reviewLicenses := 0
	for _, l := range licenses {
		if l.Category == models.LicenseForbidden {
			forbiddenLicenses++
		} else if l.Category == models.LicenseReviewRequired {
			reviewLicenses++
		}
	}

	if forbiddenLicenses > 0 {
		impact := forbiddenLicenses * 12
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Forbidden Copyleft Licenses",
			Impact:   impact,
			Count:    forbiddenLicenses,
			Reason:   fmt.Sprintf("+12 per forbidden strong copyleft license (%d detected)", forbiddenLicenses),
		})
	}

	if reviewLicenses > 0 {
		impact := reviewLicenses * 4
		totalScore += impact
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "License Review Required",
			Impact:   impact,
			Count:    reviewLicenses,
			Reason:   fmt.Sprintf("+4 per license requiring legal review (%d detected)", reviewLicenses),
		})
	}

	// 4. Remediation Credits (Suppression / Resolution with audit justification)
	if suppressedCount > 0 {
		credit := suppressedCount * -3
		if credit < -15 {
			credit = -15 // Cap maximum bonus credit
		}
		totalScore += credit
		breakdown = append(breakdown, models.RiskBreakdownItem{
			Category: "Remediation & Governance Credit",
			Impact:   credit,
			Count:    suppressedCount,
			Reason:   fmt.Sprintf("Governance credit for %d reviewed and triaged findings", suppressedCount),
		})
	}

	// Clamp final score between 0 and 100
	if totalScore < 0 {
		totalScore = 0
	}
	if totalScore > 100 {
		totalScore = 100
	}

	grade := CalculateGrade(totalScore)

	return &models.RiskCalculation{
		Score:      totalScore,
		Grade:      grade,
		Breakdown:  breakdown,
		Calculated: time.Now().UTC(),
	}
}

func CalculateGrade(score int) string {
	switch {
	case score <= 19:
		return "A"
	case score <= 39:
		return "B"
	case score <= 59:
		return "C"
	case score <= 79:
		return "D"
	default:
		return "F"
	}
}
