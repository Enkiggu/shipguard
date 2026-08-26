package github

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/shipguard/shipguard/pkg/models"
)

var (
	ErrInvalidSignature = errors.New("invalid GitHub webhook HMAC-SHA256 signature")
	ErrMissingHeader    = errors.New("missing X-Hub-Signature-256 header")
)

type Client struct {
	appID          int64
	privateKey     []byte
	webhookSecret  []byte
	httpClient     *http.Client
	apiBaseURL     string
}

func NewClient(appID int64, privateKeyPEM, webhookSecret string) *Client {
	return &Client{
		appID:         appID,
		privateKey:    []byte(privateKeyPEM),
		webhookSecret: []byte(webhookSecret),
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		apiBaseURL: "https://api.github.com",
	}
}

// VerifyWebhookSignature verifies the HMAC-SHA256 signature from GitHub
func (c *Client) VerifyWebhookSignature(payload []byte, signatureHeader string) error {
	if signatureHeader == "" {
		return ErrMissingHeader
	}

	if !strings.HasPrefix(signatureHeader, "sha256=") {
		return ErrInvalidSignature
	}

	expectedSigHex := strings.TrimPrefix(signatureHeader, "sha256=")
	expectedSig, err := hex.DecodeString(expectedSigHex)
	if err != nil {
		return ErrInvalidSignature
	}

	mac := hmac.New(sha256.New, c.webhookSecret)
	mac.Write(payload)
	actualSig := mac.Sum(nil)

	if !hmac.Equal(expectedSig, actualSig) {
		return ErrInvalidSignature
	}

	return nil
}

// CreateAppJWT generates a short-lived JWT for the GitHub App
func (c *Client) CreateAppJWT() (string, error) {
	if len(c.privateKey) == 0 {
		return "mock-gh-app-jwt", nil
	}

	signKey, err := jwt.ParseRSAPrivateKeyFromPEM(c.privateKey)
	if err != nil {
		return "", fmt.Errorf("failed to parse GitHub App private key: %w", err)
	}

	claims := jwt.RegisteredClaims{
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-60 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		Issuer:    fmt.Sprintf("%d", c.appID),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(signKey)
}

// GetInstallationToken fetches a short-lived installation access token
func (c *Client) GetInstallationToken(ctx context.Context, installationID int64) (string, error) {
	appJWT, err := c.CreateAppJWT()
	if err != nil {
		return "", err
	}

	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", c.apiBaseURL, installationID)
	req, err := http.NewRequestWithContext(ctx, "POST", url, nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", appJWT))
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("failed to create installation token (status %d): %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", err
	}

	return tokenResp.Token, nil
}

type CheckRunPayload struct {
	Name        string          `json:"name"`
	HeadSHA     string          `json:"head_sha"`
	Status      string          `json:"status"` // "queued", "in_progress", "completed"
	Conclusion  string          `json:"conclusion,omitempty"` // "success", "failure", "neutral"
	StartedAt   time.Time       `json:"started_at"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
	Output      *CheckRunOutput `json:"output,omitempty"`
}

type CheckRunOutput struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Text    string `json:"text,omitempty"`
}

// PostCheckRun updates the GitHub Checks API for a commit SHA
func (c *Client) PostCheckRun(
	ctx context.Context,
	token, owner, repo, commitSHA string,
	scan *models.Scan,
	risk *models.RiskCalculation,
	policyResult *models.PolicyEvaluationResult,
	vulnCount, secretCount, licCount int,
) error {
	if token == "" || token == "mock" {
		return nil
	}

	conclusion := "success"
	if policyResult.Status == models.PolicyFail {
		conclusion = "failure"
	} else if policyResult.Status == models.PolicyWarn {
		conclusion = "neutral"
	}

	summary := fmt.Sprintf(
		"### ShipGuard Security Scan Results\n\n"+
			"* **Risk Grade**: `%s` (Score: %d/100)\n"+
			"* **Policy Status**: `%s`\n"+
			"* **Vulnerabilities**: %d\n"+
			"* **Exposed Secrets**: %d\n"+
			"* **License Violations**: %d\n\n"+
			"View detailed interactive analysis in [ShipGuard Dashboard](http://localhost:3000/repositories/%s/scans).\n",
		risk.Grade, risk.Score, policyResult.Status, vulnCount, secretCount, licCount, scan.RepositoryID,
	)

	payload := CheckRunPayload{
		Name:       "ShipGuard Security",
		HeadSHA:    commitSHA,
		Status:     "completed",
		Conclusion: conclusion,
		StartedAt:  scan.QueuedAt,
		Output: &CheckRunOutput{
			Title:   fmt.Sprintf("ShipGuard Security: %s (Grade %s)", policyResult.Status, risk.Grade),
			Summary: summary,
		},
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("%s/repos/%s/%s/check-runs", c.apiBaseURL, owner, repo)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(data))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", fmt.Sprintf("token %s", token))
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("check run update failed (%d): %s", resp.StatusCode, string(body))
	}

	return nil
}
