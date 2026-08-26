package secrets_test

import (
	"strings"
	"testing"

	"github.com/shipguard/shipguard/internal/secrets"
)

func TestRedactSecret(t *testing.T) {
	rawSecret := "ghp_" + strings.Repeat("x", 36)
	redacted := secrets.RedactSecret(rawSecret)

	if strings.Contains(redacted, strings.Repeat("x", 10)) {
		t.Errorf("redacted string still contains inner secret data: %s", redacted)
	}

	if !strings.HasPrefix(redacted, "ghp_xx") {
		t.Errorf("expected prefix to remain preserved, got %s", redacted)
	}

	if !strings.HasSuffix(redacted, "xxxx") {
		t.Errorf("expected suffix to remain preserved, got %s", redacted)
	}
}

func TestGenerateSecretFingerprint_Deterministic(t *testing.T) {
	fp1 := secrets.GenerateSecretFingerprint("aws-access-token", "config/aws.json", 14, "AKIA1234********WXYZ")
	fp2 := secrets.GenerateSecretFingerprint("aws-access-token", "config/aws.json", 14, "AKIA1234********WXYZ")

	if fp1 != fp2 {
		t.Errorf("fingerprints should be deterministic, got %s vs %s", fp1, fp2)
	}

	fp3 := secrets.GenerateSecretFingerprint("aws-access-token", "config/aws.json", 15, "AKIA1234********WXYZ")
	if fp1 == fp3 {
		t.Errorf("fingerprints for different lines should differ")
	}
}
