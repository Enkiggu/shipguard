package risk_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/risk"
	"github.com/shipguard/shipguard/pkg/models"
)

func TestCalculateRisk_ZeroRisk(t *testing.T) {
	engine := risk.NewEngine()
	calc := engine.CalculateRisk(nil, nil, nil)

	if calc.Score != 0 {
		t.Errorf("expected score 0, got %d", calc.Score)
	}
	if calc.Grade != "A" {
		t.Errorf("expected grade A, got %s", calc.Grade)
	}
}

func TestCalculateRisk_CriticalAndSecret(t *testing.T) {
	engine := risk.NewEngine()

	vulns := []*models.VulnerabilityFinding{
		{
			ID:       uuid.New(),
			Severity: models.SeverityCritical,
			Status:   models.FindingStatusOpen,
		},
	}

	secrets := []*models.SecretFinding{
		{
			ID:     uuid.New(),
			RuleID: "aws-access-token",
			Status: models.FindingStatusOpen,
		},
	}

	calc := engine.CalculateRisk(vulns, secrets, nil)

	// Expected: 20 (critical) + 25 (secret) = 45 -> Grade C
	if calc.Score != 45 {
		t.Errorf("expected score 45, got %d", calc.Score)
	}
	if calc.Grade != "C" {
		t.Errorf("expected grade C, got %s", calc.Grade)
	}
	if len(calc.Breakdown) != 2 {
		t.Errorf("expected 2 breakdown items, got %d", len(calc.Breakdown))
	}
}

func TestCalculateRisk_GradeThresholds(t *testing.T) {
	tests := []struct {
		score int
		grade string
	}{
		{0, "A"},
		{19, "A"},
		{20, "B"},
		{39, "B"},
		{40, "C"},
		{59, "C"},
		{60, "D"},
		{79, "D"},
		{80, "F"},
		{100, "F"},
	}

	for _, tt := range tests {
		grade := risk.CalculateGrade(tt.score)
		if grade != tt.grade {
			t.Errorf("score %d: expected grade %s, got %s", tt.score, tt.grade, grade)
		}
	}
}
