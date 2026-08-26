package policy_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/policy"
	"github.com/shipguard/shipguard/pkg/models"
)

func TestPolicyEngine_PassOnCleanRepo(t *testing.T) {
	engine := policy.NewEngine()
	pol := &models.Policy{
		ID:             uuid.New(),
		Name:           "Default Policy",
		FailOnCritical: true,
		MaxHighAllowed: 0,
		FailOnSecrets:  true,
		MaxRiskScore:   70,
	}

	result := engine.Evaluate(pol, 10, nil, nil, nil, false)
	if result.Status != models.PolicyPass {
		t.Errorf("expected status PASS, got %s", result.Status)
	}
	if len(result.Violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(result.Violations))
	}
}

func TestPolicyEngine_FailOnCritical(t *testing.T) {
	engine := policy.NewEngine()
	pol := &models.Policy{
		ID:             uuid.New(),
		Name:           "Strict Policy",
		FailOnCritical: true,
	}

	vulns := []*models.VulnerabilityFinding{
		{
			ID:       uuid.New(),
			Severity: models.SeverityCritical,
			Status:   models.FindingStatusOpen,
		},
	}

	result := engine.Evaluate(pol, 25, vulns, nil, nil, false)
	if result.Status != models.PolicyFail {
		t.Errorf("expected status FAIL, got %s", result.Status)
	}
	if len(result.Violations) == 0 {
		t.Errorf("expected at least 1 violation")
	}
}

func TestPolicyEngine_FailOnForbiddenLicense(t *testing.T) {
	engine := policy.NewEngine()
	pol := &models.Policy{
		ID:                      uuid.New(),
		Name:                    "License Policy",
		FailOnForbiddenLicenses: true,
	}

	licenses := []*models.LicenseFinding{
		{
			ID:          uuid.New(),
			PackageName: "viral-lib",
			SPDXID:      "GPL-3.0-only",
			Category:    models.LicenseForbidden,
		},
	}

	result := engine.Evaluate(pol, 15, nil, nil, licenses, false)
	if result.Status != models.PolicyFail {
		t.Errorf("expected status FAIL on forbidden license, got %s", result.Status)
	}
}
