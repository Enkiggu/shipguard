package github_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/shipguard/shipguard/internal/github"
)

func TestVerifyWebhookSignature_Valid(t *testing.T) {
	secret := "test-secret-key-123"
	client := github.NewClient(12345, "", secret)

	payload := []byte(`{"action":"push","repository":{"full_name":"org/repo"}}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sigHex := hex.EncodeToString(mac.Sum(nil))
	header := "sha256=" + sigHex

	if err := client.VerifyWebhookSignature(payload, header); err != nil {
		t.Errorf("expected valid signature, got error: %v", err)
	}
}

func TestVerifyWebhookSignature_Invalid(t *testing.T) {
	secret := "test-secret-key-123"
	client := github.NewClient(12345, "", secret)

	payload := []byte(`{"action":"push","repository":{"full_name":"org/repo"}}`)
	header := "sha256=invalid_hex_signature_value_00000000000000000000000000000000"

	if err := client.VerifyWebhookSignature(payload, header); err == nil {
		t.Errorf("expected error on invalid signature, got nil")
	}
}

func TestVerifyWebhookSignature_MissingHeader(t *testing.T) {
	client := github.NewClient(12345, "", "secret")
	payload := []byte(`{}`)

	if err := client.VerifyWebhookSignature(payload, ""); err != github.ErrMissingHeader {
		t.Errorf("expected ErrMissingHeader, got %v", err)
	}
}
