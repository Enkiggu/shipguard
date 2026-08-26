package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type DependencyDiscovery struct{}

func NewDependencyDiscovery() *DependencyDiscovery {
	return &DependencyDiscovery{}
}

func (d *DependencyDiscovery) Discover(ctx context.Context, orgID, repoID, scanID uuid.UUID, rootDir string) ([]*models.Dependency, error) {
	var results []*models.Dependency

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			// Skip hidden dirs or node_modules / vendor during discovery
			if info != nil && info.IsDir() && (strings.HasPrefix(info.Name(), ".") || info.Name() == "node_modules" || info.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}

		relPath, _ := filepath.Rel(rootDir, path)
		fileName := info.Name()

		switch {
		case fileName == "package-lock.json":
			deps, err := d.parsePackageLock(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "package.json" && !fileExists(filepath.Join(filepath.Dir(path), "package-lock.json")):
			deps, err := d.parsePackageJSON(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "requirements.txt":
			deps, err := d.parseRequirementsTxt(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "poetry.lock":
			deps, err := d.parsePoetryLock(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "go.mod":
			deps, err := d.parseGoMod(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "pom.xml":
			deps, err := d.parsePomXML(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		case fileName == "Cargo.lock":
			deps, err := d.parseCargoLock(orgID, repoID, scanID, path, relPath)
			if err == nil {
				results = append(results, deps...)
			}
		}

		return nil
	})

	return results, err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

type packageLockJSON struct {
	Packages     map[string]struct {
		Version   string `json:"version"`
		Dev       bool   `json:"dev"`
		License   string `json:"license"`
		Resolved  string `json:"resolved"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version   string `json:"version"`
		Dev       bool   `json:"dev"`
		Requires  map[string]string `json:"requires"`
	} `json:"dependencies"`
}

func (d *DependencyDiscovery) parsePackageLock(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}

	var lock packageLockJSON
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, err
	}

	var deps []*models.Dependency
	seen := make(map[string]bool)

	// v2 / v3 package lock format
	for pkgPath, pkg := range lock.Packages {
		if pkgPath == "" {
			continue // Root package
		}
		name := strings.TrimPrefix(pkgPath, "node_modules/")
		if seen[name] {
			continue
		}
		seen[name] = true

		scope := models.ScopeTransitive
		if !strings.Contains(strings.TrimPrefix(pkgPath, "node_modules/"), "node_modules/") {
			scope = models.ScopeDirect
		}

		licenses := []string{}
		if pkg.License != "" {
			licenses = append(licenses, pkg.License)
		}

		deps = append(deps, &models.Dependency{
			ID:             uuid.New(),
			ScanID:         scanID,
			RepositoryID:   repoID,
			OrganizationID: orgID,
			Ecosystem:      "npm",
			Name:           name,
			Version:        pkg.Version,
			Scope:          scope,
			PackageURL:     fmt.Sprintf("pkg:npm/%s@%s", name, pkg.Version),
			Licenses:       licenses,
			SourceFile:     relPath,
		})
	}

	// v1 package lock format fallback
	if len(deps) == 0 {
		for name, pkg := range lock.Dependencies {
			deps = append(deps, &models.Dependency{
				ID:             uuid.New(),
				ScanID:         scanID,
				RepositoryID:   repoID,
				OrganizationID: orgID,
				Ecosystem:      "npm",
				Name:           name,
				Version:        pkg.Version,
				Scope:          models.ScopeDirect,
				PackageURL:     fmt.Sprintf("pkg:npm/%s@%s", name, pkg.Version),
				Licenses:       []string{},
				SourceFile:     relPath,
			})
		}
	}

	return deps, nil
}

func (d *DependencyDiscovery) parsePackageJSON(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}

	var p struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}

	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}

	var deps []*models.Dependency
	for name, ver := range p.Dependencies {
		cleanVer := strings.TrimPrefix(strings.TrimPrefix(ver, "^"), "~")
		deps = append(deps, &models.Dependency{
			ID:             uuid.New(),
			ScanID:         scanID,
			RepositoryID:   repoID,
			OrganizationID: orgID,
			Ecosystem:      "npm",
			Name:           name,
			Version:        cleanVer,
			Scope:          models.ScopeDirect,
			PackageURL:     fmt.Sprintf("pkg:npm/%s@%s", name, cleanVer),
			Licenses:       []string{},
			SourceFile:     relPath,
		})
	}

	return deps, nil
}

func (d *DependencyDiscovery) parseRequirementsTxt(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	file, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var deps []*models.Dependency
	scanner := bufio.NewScanner(file)
	reqRe := regexp.MustCompile(`^([a-zA-Z0-9_\-\.]+)(?:==|>=|<=|~=|>|<)?([a-zA-Z0-9_\-\.]+)?`)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		matches := reqRe.FindStringSubmatch(line)
		if len(matches) > 1 {
			name := matches[1]
			ver := "latest"
			if len(matches) > 2 && matches[2] != "" {
				ver = matches[2]
			}

			deps = append(deps, &models.Dependency{
				ID:             uuid.New(),
				ScanID:         scanID,
				RepositoryID:   repoID,
				OrganizationID: orgID,
				Ecosystem:      "pypi",
				Name:           name,
				Version:        ver,
				Scope:          models.ScopeDirect,
				PackageURL:     fmt.Sprintf("pkg:pypi/%s@%s", name, ver),
				Licenses:       []string{},
				SourceFile:     relPath,
			})
		}
	}

	return deps, nil
}

func (d *DependencyDiscovery) parsePoetryLock(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	file, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var deps []*models.Dependency
	scanner := bufio.NewScanner(file)
	var currentName, currentVer, category string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			if currentName != "" && currentVer != "" {
				scope := models.ScopeDirect
				if category == "dev" {
					scope = models.ScopeTransitive
				}
				deps = append(deps, &models.Dependency{
					ID:             uuid.New(),
					ScanID:         scanID,
					RepositoryID:   repoID,
					OrganizationID: orgID,
					Ecosystem:      "pypi",
					Name:           currentName,
					Version:        currentVer,
					Scope:          scope,
					PackageURL:     fmt.Sprintf("pkg:pypi/%s@%s", currentName, currentVer),
					Licenses:       []string{},
					SourceFile:     relPath,
				})
			}
			currentName, currentVer, category = "", "", ""
			continue
		}

		if strings.HasPrefix(line, "name = ") {
			currentName = strings.Trim(strings.TrimPrefix(line, "name = "), "\"")
		} else if strings.HasPrefix(line, "version = ") {
			currentVer = strings.Trim(strings.TrimPrefix(line, "version = "), "\"")
		} else if strings.HasPrefix(line, "category = ") {
			category = strings.Trim(strings.TrimPrefix(line, "category = "), "\"")
		}
	}

	if currentName != "" && currentVer != "" {
		deps = append(deps, &models.Dependency{
			ID:             uuid.New(),
			ScanID:         scanID,
			RepositoryID:   repoID,
			OrganizationID: orgID,
			Ecosystem:      "pypi",
			Name:           currentName,
			Version:        currentVer,
			Scope:          models.ScopeDirect,
			PackageURL:     fmt.Sprintf("pkg:pypi/%s@%s", currentName, currentVer),
			Licenses:       []string{},
			SourceFile:     relPath,
		})
	}

	return deps, nil
}

func (d *DependencyDiscovery) parseGoMod(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	file, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var deps []*models.Dependency
	scanner := bufio.NewScanner(file)
	inRequire := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		if line == "require (" {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}

		if inRequire || strings.HasPrefix(line, "require ") {
			cleanLine := strings.TrimPrefix(line, "require ")
			parts := strings.Fields(cleanLine)
			if len(parts) >= 2 {
				name := parts[0]
				version := parts[1]
				scope := models.ScopeDirect
				if strings.Contains(line, "// indirect") {
					scope = models.ScopeTransitive
				}

				deps = append(deps, &models.Dependency{
					ID:             uuid.New(),
					ScanID:         scanID,
					RepositoryID:   repoID,
					OrganizationID: orgID,
					Ecosystem:      "golang",
					Name:           name,
					Version:        version,
					Scope:          scope,
					PackageURL:     fmt.Sprintf("pkg:golang/%s@%s", name, version),
					Licenses:       []string{},
					SourceFile:     relPath,
				})
			}
		}
	}

	return deps, nil
}

func (d *DependencyDiscovery) parsePomXML(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}

	content := string(data)
	var deps []*models.Dependency
	depRe := regexp.MustCompile(`(?s)<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>(?:\s*<version>([^<]+)</version>)?`)

	matches := depRe.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		if len(m) >= 3 {
			groupId := strings.TrimSpace(m[1])
			artifactId := strings.TrimSpace(m[2])
			version := "RELEASE"
			if len(m) >= 4 && m[3] != "" {
				version = strings.TrimSpace(m[3])
			}
			name := fmt.Sprintf("%s:%s", groupId, artifactId)

			deps = append(deps, &models.Dependency{
				ID:             uuid.New(),
				ScanID:         scanID,
				RepositoryID:   repoID,
				OrganizationID: orgID,
				Ecosystem:      "maven",
				Name:           name,
				Version:        version,
				Scope:          models.ScopeDirect,
				PackageURL:     fmt.Sprintf("pkg:maven/%s/%s@%s", groupId, artifactId, version),
				Licenses:       []string{},
				SourceFile:     relPath,
			})
		}
	}

	return deps, nil
}

func (d *DependencyDiscovery) parseCargoLock(orgID, repoID, scanID uuid.UUID, absPath, relPath string) ([]*models.Dependency, error) {
	file, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var deps []*models.Dependency
	scanner := bufio.NewScanner(file)
	var currentName, currentVer string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			if currentName != "" && currentVer != "" {
				deps = append(deps, &models.Dependency{
					ID:             uuid.New(),
					ScanID:         scanID,
					RepositoryID:   repoID,
					OrganizationID: orgID,
					Ecosystem:      "cargo",
					Name:           currentName,
					Version:        currentVer,
					Scope:          models.ScopeDirect,
					PackageURL:     fmt.Sprintf("pkg:cargo/%s@%s", currentName, currentVer),
					Licenses:       []string{},
					SourceFile:     relPath,
				})
			}
			currentName, currentVer = "", ""
			continue
		}

		if strings.HasPrefix(line, "name = ") {
			currentName = strings.Trim(strings.TrimPrefix(line, "name = "), "\"")
		} else if strings.HasPrefix(line, "version = ") {
			currentVer = strings.Trim(strings.TrimPrefix(line, "version = "), "\"")
		}
	}

	if currentName != "" && currentVer != "" {
		deps = append(deps, &models.Dependency{
			ID:             uuid.New(),
			ScanID:         scanID,
			RepositoryID:   repoID,
			OrganizationID: orgID,
			Ecosystem:      "cargo",
			Name:           currentName,
			Version:        currentVer,
			Scope:          models.ScopeDirect,
			PackageURL:     fmt.Sprintf("pkg:cargo/%s@%s", currentName, currentVer),
			Licenses:       []string{},
			SourceFile:     relPath,
		})
	}

	return deps, nil
}
