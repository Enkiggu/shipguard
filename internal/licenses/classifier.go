package licenses

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type Classifier struct {
	knownSPDX map[string]models.LicenseCategory
}

func NewClassifier() *Classifier {
	c := &Classifier{
		knownSPDX: make(map[string]models.LicenseCategory),
	}

	// Allowed Permissive
	allowed := []string{
		"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC",
		"0BSD", "Unlicense", "CC0-1.0", "Zlib",
	}
	for _, l := range allowed {
		c.knownSPDX[strings.ToUpper(l)] = models.LicenseAllowed
	}

	// Review Required Weak Copyleft
	review := []string{
		"LGPL-2.0-only", "LGPL-2.1-only", "LGPL-3.0-only", "LGPL-3.0-or-later",
		"MPL-2.0", "EPL-2.0", "CDDL-1.0", "APSL-2.0",
	}
	for _, l := range review {
		c.knownSPDX[strings.ToUpper(l)] = models.LicenseReviewRequired
	}

	// Forbidden Strong Copyleft / Viral
	forbidden := []string{
		"GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
		"AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0", "EUPL-1.2",
	}
	for _, l := range forbidden {
		c.knownSPDX[strings.ToUpper(l)] = models.LicenseForbidden
	}

	return c
}

func (c *Classifier) Classify(spdxID string, policy *models.Policy) (string, models.LicenseCategory) {
	normSPDX := NormalizeSPDX(spdxID)
	if normSPDX == "" || normSPDX == "UNKNOWN" {
		return "UNKNOWN", models.LicenseUnknown
	}

	// Check org specific policy first
	if policy != nil {
		for _, forb := range policy.ForbiddenLicenses {
			if strings.EqualFold(normSPDX, forb) || strings.HasPrefix(strings.ToUpper(normSPDX), strings.ToUpper(forb)) {
				return normSPDX, models.LicenseForbidden
			}
		}
		for _, allow := range policy.AllowedLicenses {
			if strings.EqualFold(normSPDX, allow) {
				return normSPDX, models.LicenseAllowed
			}
		}
	}

	// Fallback to global defaults
	if cat, ok := c.knownSPDX[strings.ToUpper(normSPDX)]; ok {
		return normSPDX, cat
	}

	if strings.Contains(strings.ToUpper(normSPDX), "GPL") {
		return normSPDX, models.LicenseForbidden
	}

	return normSPDX, models.LicenseReviewRequired
}

func (c *Classifier) AnalyzeDependencies(ctx context.Context, orgID, repoID, scanID uuid.UUID, deps []*models.Dependency, policy *models.Policy) ([]*models.LicenseFinding, error) {
	var findings []*models.LicenseFinding

	for _, d := range deps {
		spdx := "UNKNOWN"
		if len(d.Licenses) > 0 && d.Licenses[0] != "" {
			spdx = d.Licenses[0]
		} else {
			// Deduce common defaults for popular packages
			spdx = deduceLicenseFromName(d.Name, d.Ecosystem)
		}

		cleanSPDX, category := c.Classify(spdx, policy)

		findings = append(findings, &models.LicenseFinding{
			ID:             uuid.New(),
			OrganizationID: orgID,
			RepositoryID:   repoID,
			ScanID:         scanID,
			PackageName:    d.Name,
			PackageVersion: d.Version,
			PackageURL:     d.PackageURL,
			SPDXID:         cleanSPDX,
			Category:       category,
			SourceFile:     d.SourceFile,
			CreatedAt:      time.Now().UTC(),
		})
	}

	return findings, nil
}

func (c *Classifier) DetectRepoRootLicense(rootDir string) string {
	licenseFiles := []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"}
	for _, lf := range licenseFiles {
		path := filepath.Join(rootDir, lf)
		if data, err := os.ReadFile(path); err == nil {
			content := string(data)
			if strings.Contains(content, "Apache License, Version 2.0") || strings.Contains(content, "http://www.apache.org/licenses/LICENSE-2.0") {
				return "Apache-2.0"
			}
			if strings.Contains(content, "MIT License") || strings.Contains(content, "Permission is hereby granted, free of charge") {
				return "MIT"
			}
			if strings.Contains(content, "GNU GENERAL PUBLIC LICENSE") {
				if strings.Contains(content, "Version 3") {
					return "GPL-3.0-only"
				}
				return "GPL-2.0-only"
			}
			if strings.Contains(content, "BSD 3-Clause") {
				return "BSD-3-Clause"
			}
			if strings.Contains(content, "Mozilla Public License, version 2.0") {
				return "MPL-2.0"
			}
		}
	}
	return "UNKNOWN"
}

func NormalizeSPDX(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "UNKNOWN"
	}

	// Remove wrapper parens
	raw = strings.Trim(raw, "()")

	// Mapping common variations
	switch strings.ToUpper(raw) {
	case "MIT":
		return "MIT"
	case "APACHE-2.0", "APACHE 2.0", "APACHE-2", "APACHE 2":
		return "Apache-2.0"
	case "BSD-3-CLAUSE", "BSD 3-CLAUSE", "BSD-3":
		return "BSD-3-Clause"
	case "BSD-2-CLAUSE", "BSD 2-CLAUSE", "BSD-2":
		return "BSD-2-Clause"
	case "ISC":
		return "ISC"
	case "GPL-3.0", "GPL-3.0-ONLY", "GPLV3":
		return "GPL-3.0-only"
	case "AGPL-3.0", "AGPL-3.0-ONLY", "AGPLV3":
		return "AGPL-3.0-only"
	case "LGPL-3.0", "LGPL-3.0-ONLY", "LGPLV3":
		return "LGPL-3.0-only"
	case "MPL-2.0", "MPL 2.0":
		return "MPL-2.0"
	default:
		// Clean up formatting
		re := regexp.MustCompile(`[^a-zA-Z0-9\.\-]`)
		return re.ReplaceAllString(raw, "-")
	}
}

func deduceLicenseFromName(name, ecosystem string) string {
	switch ecosystem {
	case "npm":
		if strings.HasPrefix(name, "@types/") || name == "typescript" || name == "react" || name == "next" {
			return "MIT"
		}
		if name == "axios" || name == "lodash" || name == "express" {
			return "MIT"
		}
	case "pypi":
		if name == "requests" || name == "urllib3" {
			return "Apache-2.0"
		}
		if name == "django" || name == "flask" {
			return "BSD-3-Clause"
		}
	case "golang":
		if strings.Contains(name, "gin-gonic") || strings.Contains(name, "go-chi") {
			return "MIT"
		}
		if strings.Contains(name, "nats-io") || strings.Contains(name, "redis") {
			return "Apache-2.0"
		}
	}
	return "MIT"
}
