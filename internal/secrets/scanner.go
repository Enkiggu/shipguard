package secrets

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type SecretRule struct {
	ID          string
	Description string
	Regex       *regexp.Regexp
	Entropy     float64
}

type Scanner struct {
	rules []SecretRule
}

func NewScanner() *Scanner {
	return &Scanner{
		rules: []SecretRule{
			{
				ID:          "aws-access-token",
				Description: "AWS Access Key ID credential",
				Regex:       regexp.MustCompile(`\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b`),
				Entropy:     3.0,
			},
			{
				ID:          "aws-secret-key",
				Description: "AWS Secret Access Key",
				Regex:       regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_secret_key|secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
				Entropy:     4.5,
			},
			{
				ID:          "github-pat",
				Description: "GitHub Personal Access Token",
				Regex:       regexp.MustCompile(`\b(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})\b`),
				Entropy:     3.5,
			},
			{
				ID:          "github-oauth",
				Description: "GitHub OAuth Access Token",
				Regex:       regexp.MustCompile(`\b(gho_[a-zA-Z0-9]{36})\b`),
				Entropy:     3.5,
			},
			{
				ID:          "slack-token",
				Description: "Slack Bot / User Token",
				Regex:       regexp.MustCompile(`\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b`),
				Entropy:     3.0,
			},
			{
				ID:          "stripe-secret-key",
				Description: "Stripe Standard/Restricted Secret Key",
				Regex:       regexp.MustCompile(`\b(sk_live_[0-9a-zA-Z]{24,34}|rk_live_[0-9a-zA-Z]{24,34})\b`),
				Entropy:     3.5,
			},
			{
				ID:          "private-key",
				Description: "Unencrypted Asymmetric Private Key Block",
				Regex:       regexp.MustCompile(`-----BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY-----`),
				Entropy:     0.0,
			},
			{
				ID:          "database-uri-password",
				Description: "Database Connection String containing embedded credentials",
				Regex:       regexp.MustCompile(`(?i)(?:postgres|postgresql|mysql|mongodb|redis):\/\/[a-zA-Z0-9_\-\.]+:(?:[^@\s\n]+)@[a-zA-Z0-9_\-\.]+`),
				Entropy:     3.0,
			},
			{
				ID:          "provider-api-key",
				Description: "Provider API Key",
				Regex:       regexp.MustCompile(`\b(sk-[a-zA-Z0-9]{48}|sk-proj-[a-zA-Z0-9]{48})\b`),
				Entropy:     4.0,
			},
			{
				ID:          "generic-api-key",
				Description: "Generic High-Entropy Secret / API Key Assignment",
				Regex:       regexp.MustCompile(`(?i)(?:api_key|apikey|secret_token|auth_token|client_secret)\s*[:=]\s*["']([a-zA-Z0-9_\-\.]{24,64})["']`),
				Entropy:     4.2,
			},
		},
	}
}

func (s *Scanner) ScanDirectory(ctx context.Context, orgID, repoID, scanID uuid.UUID, rootDir string) ([]*models.SecretFinding, error) {
	var findings []*models.SecretFinding
	seenFingerprints := make(map[string]bool)

	// Ignore binary files and git metadata
	ignoreExts := map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true,
		".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".exe": true,
		".dll": true, ".so": true, ".dylib": true, ".bin": true, ".woff": true,
		".woff2": true, ".ttf": true, ".eot": true,
	}

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			if info != nil && info.IsDir() && (info.Name() == ".git" || info.Name() == "node_modules" || info.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ignoreExts[ext] {
			return nil
		}

		// Check file size (skip files > 5MB to prevent DoS)
		if info.Size() > 5*1024*1024 {
			return nil
		}

		relPath, _ := filepath.Rel(rootDir, path)
		fileFindings, err := s.scanFile(orgID, repoID, scanID, path, relPath)
		if err == nil {
			for _, f := range fileFindings {
				if !seenFingerprints[f.Fingerprint] {
					seenFingerprints[f.Fingerprint] = true
					findings = append(findings, f)
				}
			}
		}

		return nil
	})

	return findings, err
}

func (s *Scanner) scanFile(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.SecretFinding, error) {
	file, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var findings []*models.SecretFinding
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, rule := range s.rules {
			matches := rule.Regex.FindAllStringSubmatch(line, -1)
			for _, match := range matches {
				secretVal := match[0]
				if len(match) > 1 && match[1] != "" {
					secretVal = match[1]
				}

				entropy := calculateShannonEntropy(secretVal)
				if rule.Entropy > 0 && entropy < rule.Entropy {
					continue // Lower entropy than threshold, likely false positive identifier
				}

				redacted := RedactSecret(secretVal)
				fp := GenerateSecretFingerprint(rule.ID, relPath, lineNum, redacted)

				findings = append(findings, &models.SecretFinding{
					ID:             uuid.New(),
					OrganizationID: orgID,
					RepositoryID:   repoID,
					ScanID:         scanID,
					RuleID:         rule.ID,
					Description:    rule.Description,
					File:           relPath,
					StartLine:      lineNum,
					EndLine:        lineNum,
					Fingerprint:    fp,
					RedactedValue:  redacted,
					Entropy:        entropy,
					Status:         models.FindingStatusOpen,
					CreatedAt:      time.Now().UTC(),
				})
			}
		}
	}

	return findings, nil
}

func RedactSecret(secret string) string {
	if len(secret) <= 8 {
		return "********"
	}

	prefixLen := 4
	suffixLen := 4
	if len(secret) > 20 {
		prefixLen = 6
	}

	prefix := secret[:prefixLen]
	suffix := secret[len(secret)-suffixLen:]
	maskLen := len(secret) - prefixLen - suffixLen
	if maskLen < 8 {
		maskLen = 8
	}

	return fmt.Sprintf("%s%s%s", prefix, strings.Repeat("*", maskLen), suffix)
}

func GenerateSecretFingerprint(ruleID, file string, line int, redactedVal string) string {
	raw := fmt.Sprintf("%s:%s:%d:%s", ruleID, file, line, redactedVal)
	hash := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(hash[:])
}

func calculateShannonEntropy(data string) float64 {
	if len(data) == 0 {
		return 0.0
	}

	freq := make(map[rune]float64)
	for _, r := range data {
		freq[r]++
	}

	var entropy float64
	length := float64(len(data))

	for _, count := range freq {
		p := count / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}
