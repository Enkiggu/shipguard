package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/pkg/models"
)

type CycloneDXDoc struct {
	BOMFormat    string              `json:"bomFormat"`
	SpecVersion  string              `json:"specVersion"`
	SerialNumber string              `json:"serialNumber"`
	Version      int                 `json:"version"`
	Metadata     CycloneDXMetadata   `json:"metadata"`
	Components   []CycloneDXComp     `json:"components"`
	Dependencies []CycloneDXDepRel   `json:"dependencies,omitempty"`
}

type CycloneDXMetadata struct {
	Timestamp time.Time          `json:"timestamp"`
	Tools     []CycloneDXTool    `json:"tools"`
	Component CycloneDXRootComp  `json:"component"`
}

type CycloneDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CycloneDXRootComp struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CycloneDXComp struct {
	BOMRef      string              `json:"bom-ref"`
	Type        string              `json:"type"`
	Name        string              `json:"name"`
	Version     string              `json:"version"`
	PURL        string              `json:"purl,omitempty"`
	Scope       string              `json:"scope,omitempty"`
	Licenses    []CycloneDXLicense  `json:"licenses,omitempty"`
	Hashes      []CycloneDXHash     `json:"hashes,omitempty"`
}

type CycloneDXLicense struct {
	License struct {
		ID   string `json:"id,omitempty"`
		Name string `json:"name,omitempty"`
	} `json:"license"`
}

type CycloneDXHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type CycloneDXDepRel struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type SPDXDoc struct {
	SPDXVersion       string           `json:"spdxVersion"`
	DataLicense       string           `json:"dataLicense"`
	SPDXID            string           `json:"SPDXID"`
	Name              string           `json:"name"`
	DocumentNamespace string           `json:"documentNamespace"`
	CreationInfo      SPDXCreationInfo `json:"creationInfo"`
	Packages          []SPDXPackage    `json:"packages"`
	Relationships     []SPDXRel        `json:"relationships,omitempty"`
}

type SPDXCreationInfo struct {
	Created            time.Time `json:"created"`
	Creators           []string  `json:"creators"`
	LicenseListVersion string    `json:"licenseListVersion"`
}

type SPDXPackage struct {
	SPDXID           string           `json:"SPDXID"`
	Name             string           `json:"name"`
	VersionInfo      string           `json:"versionInfo"`
	DownloadLocation string           `json:"downloadLocation"`
	LicenseConcluded string           `json:"licenseConcluded"`
	LicenseDeclared  string           `json:"licenseDeclared"`
	ExternalRefs     []SPDXExternalRef `json:"externalRefs,omitempty"`
}

type SPDXExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type SPDXRel struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

type Generator struct{}

func NewGenerator() *Generator {
	return &Generator{}
}

func (g *Generator) GenerateCycloneDX(repo *models.Repository, scan *models.Scan, deps []*models.Dependency) ([]byte, error) {
	doc := CycloneDXDoc{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: fmt.Sprintf("urn:uuid:%s", uuid.New().String()),
		Version:      1,
		Metadata: CycloneDXMetadata{
			Timestamp: time.Now().UTC(),
			Tools: []CycloneDXTool{
				{
					Vendor:  "ShipGuard Security",
					Name:    "ShipGuard SBOM Engine",
					Version: "1.0.0",
				},
			},
			Component: CycloneDXRootComp{
				Type:    "application",
				Name:    repo.FullName,
				Version: scan.CommitSHA,
			},
		},
		Components: make([]CycloneDXComp, 0, len(deps)),
	}

	for _, d := range deps {
		scope := "required"
		if d.Scope == models.ScopeTransitive {
			scope = "optional"
		}

		comp := CycloneDXComp{
			BOMRef:  d.PackageURL,
			Type:    "library",
			Name:    d.Name,
			Version: d.Version,
			PURL:    d.PackageURL,
			Scope:   scope,
		}

		for _, lic := range d.Licenses {
			var l CycloneDXLicense
			l.License.ID = lic
			comp.Licenses = append(comp.Licenses, l)
		}

		// Synthetic hash for component fingerprint
		h := sha256.Sum256([]byte(d.PackageURL))
		comp.Hashes = append(comp.Hashes, CycloneDXHash{
			Alg:     "SHA-256",
			Content: hex.EncodeToString(h[:]),
		})

		doc.Components = append(doc.Components, comp)
	}

	return json.MarshalIndent(doc, "", "  ")
}

func (g *Generator) GenerateSPDX(repo *models.Repository, scan *models.Scan, deps []*models.Dependency) ([]byte, error) {
	doc := SPDXDoc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              repo.FullName,
		DocumentNamespace: fmt.Sprintf("https://shipguard.io/spdxdocs/%s-%s-%s", repo.Owner, repo.Name, scan.CommitSHA),
		CreationInfo: SPDXCreationInfo{
			Created: time.Now().UTC(),
			Creators: []string{
				"Tool: ShipGuard SBOM Engine 1.0.0",
				"Organization: ShipGuard Security",
			},
			LicenseListVersion: "3.22",
		},
		Packages:      make([]SPDXPackage, 0, len(deps)+1),
		Relationships: make([]SPDXRel, 0, len(deps)),
	}

	rootPkg := SPDXPackage{
		SPDXID:           "SPDXRef-RootPackage",
		Name:             repo.FullName,
		VersionInfo:      scan.CommitSHA,
		DownloadLocation: "NOASSERTION",
		LicenseConcluded: "NOASSERTION",
		LicenseDeclared:  "NOASSERTION",
	}
	doc.Packages = append(doc.Packages, rootPkg)

	for i, d := range deps {
		pkgSPDXID := fmt.Sprintf("SPDXRef-Package-%d", i+1)
		lic := "NOASSERTION"
		if len(d.Licenses) > 0 {
			lic = d.Licenses[0]
		}

		pkg := SPDXPackage{
			SPDXID:           pkgSPDXID,
			Name:             d.Name,
			VersionInfo:      d.Version,
			DownloadLocation: "NOASSERTION",
			LicenseConcluded: lic,
			LicenseDeclared:  lic,
			ExternalRefs: []SPDXExternalRef{
				{
					ReferenceCategory: "PACKAGE-MANAGER",
					ReferenceType:     "purl",
					ReferenceLocator:  d.PackageURL,
				},
			},
		}
		doc.Packages = append(doc.Packages, pkg)

		doc.Relationships = append(doc.Relationships, SPDXRel{
			SPDXElementID:      "SPDXRef-RootPackage",
			RelationshipType:   "DEPENDS_ON",
			RelatedSPDXElement: pkgSPDXID,
		})
	}

	return json.MarshalIndent(doc, "", "  ")
}

func ValidateSBOM(format string, data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("SBOM data is empty")
	}

	switch format {
	case "CycloneDX-JSON-1.5":
		var doc CycloneDXDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("invalid CycloneDX JSON structure: %w", err)
		}
		if doc.BOMFormat != "CycloneDX" || doc.SpecVersion == "" {
			return fmt.Errorf("missing standard CycloneDX format headers")
		}
	case "SPDX-JSON-2.3":
		var doc SPDXDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("invalid SPDX JSON structure: %w", err)
		}
		if doc.SPDXVersion != "SPDX-2.3" || doc.SPDXID == "" {
			return fmt.Errorf("missing standard SPDX version headers")
		}
	default:
		return fmt.Errorf("unsupported SBOM specification format: %s", format)
	}

	return nil
}
