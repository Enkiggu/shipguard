package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/database"
	"github.com/shipguard/shipguard/internal/github"
	"github.com/shipguard/shipguard/internal/licenses"
	"github.com/shipguard/shipguard/internal/policy"
	"github.com/shipguard/shipguard/internal/queue"
	"github.com/shipguard/shipguard/internal/reports"
	"github.com/shipguard/shipguard/internal/repository"
	"github.com/shipguard/shipguard/internal/risk"
	"github.com/shipguard/shipguard/internal/sbom"
	"github.com/shipguard/shipguard/internal/secrets"
	"github.com/shipguard/shipguard/internal/storage"
	"github.com/shipguard/shipguard/internal/telemetry"
	"github.com/shipguard/shipguard/internal/vulnerability"
	"github.com/shipguard/shipguard/pkg/models"
)

type Orchestrator struct {
	store        database.RepositoryStore
	storage      storage.Storage
	checkout     *repository.CheckoutService
	discovery    *DependencyDiscovery
	sbomGen      *sbom.Generator
	vulnScanner  vulnerability.Scanner
	secretScan   *secrets.Scanner
	licenseClass *licenses.Classifier
	policyEngine *policy.Engine
	riskEngine   *risk.Engine
	reportGen    *reports.Generator
	ghClient     *github.Client
	metrics      *telemetry.Metrics
}

func NewOrchestrator(
	store database.RepositoryStore,
	storage storage.Storage,
	ghClient *github.Client,
	metrics *telemetry.Metrics,
) *Orchestrator {
	return &Orchestrator{
		store:        store,
		storage:      storage,
		checkout:     repository.NewCheckoutService(),
		discovery:    NewDependencyDiscovery(),
		sbomGen:      sbom.NewGenerator(),
		vulnScanner:  vulnerability.NewOSVScanner(""),
		secretScan:   secrets.NewScanner(),
		licenseClass: licenses.NewClassifier(),
		policyEngine: policy.NewEngine(),
		riskEngine:   risk.NewEngine(),
		reportGen:    reports.NewGenerator(),
		ghClient:     ghClient,
		metrics:      metrics,
	}
}

func (o *Orchestrator) ProcessScanJob(ctx context.Context, job *queue.ScanJobMessage) error {
	startTime := time.Now().UTC()
	slog.InfoContext(ctx, "Starting scan orchestration",
		"scan_id", job.ScanID,
		"repo", job.RepoFullName,
		"commit", job.CommitSHA,
	)

	scan, err := o.store.GetScanByID(ctx, job.OrganizationID, job.ScanID)
	if err != nil || scan == nil {
		return fmt.Errorf("scan not found: %w", err)
	}

	repo, err := o.store.GetRepositoryByID(ctx, job.OrganizationID, job.RepositoryID)
	if err != nil || repo == nil {
		return fmt.Errorf("repository not found: %w", err)
	}

	if o.metrics != nil {
		o.metrics.ActiveScanGauge.Inc()
		defer o.metrics.ActiveScanGauge.Dec()
	}

	// 1. Check out repository to isolated workspace
	o.updateScanStep(ctx, scan, models.ScanStatusCloning, 10, "Cloning repository into isolated workspace...")
	ws, err := o.checkout.CreateWorkspace(ctx, job.RepoFullName, job.CommitSHA, job.CloneURL)
	if err != nil {
		o.failScan(ctx, scan, fmt.Sprintf("Failed to checkout repository: %v", err))
		return err
	}
	defer ws.Close()

	// 2. Discover Dependencies
	o.updateScanStep(ctx, scan, models.ScanStatusAnalyzing, 25, "Analyzing lockfiles and source manifests...")
	deps, err := o.discovery.Discover(ctx, job.OrganizationID, job.RepositoryID, job.ScanID, ws.Path)
	if err != nil {
		slog.WarnContext(ctx, "Error during dependency discovery", "error", err)
	}

	if err := o.store.InsertDependencies(ctx, deps); err != nil {
		slog.ErrorContext(ctx, "Failed to persist dependencies", "error", err)
	}

	if o.metrics != nil {
		for _, d := range deps {
			o.metrics.DependenciesDiscovered.WithLabelValues(d.Ecosystem).Inc()
		}
	}

	// 3. Generate SBOM (CycloneDX & SPDX)
	o.updateScanStep(ctx, scan, models.ScanStatusGeneratingSBOM, 40, "Generating CycloneDX & SPDX SBOM artifacts...")
	cycloneData, err := o.sbomGen.GenerateCycloneDX(repo, scan, deps)
	if err == nil {
		cdxKey := fmt.Sprintf("sboms/%s/%s/cyclonedx.json", repo.ID, scan.ID)
		chk, putErr := o.storage.Put(ctx, cdxKey, cycloneData, "application/json")
		if putErr == nil {
			_ = o.store.InsertSBOMArtifact(ctx, &models.SBOMArtifact{
				ID:             uuid.New(),
				ScanID:         scan.ID,
				RepositoryID:   repo.ID,
				OrganizationID: scan.OrganizationID,
				Format:         "CycloneDX-JSON-1.5",
				StorageKey:     cdxKey,
				SHA256Checksum: chk,
				ComponentCount: len(deps),
				CreatedAt:      time.Now().UTC(),
			})
		}
	}

	spdxData, err := o.sbomGen.GenerateSPDX(repo, scan, deps)
	if err == nil {
		spdxKey := fmt.Sprintf("sboms/%s/%s/spdx.json", repo.ID, scan.ID)
		chk, putErr := o.storage.Put(ctx, spdxKey, spdxData, "application/json")
		if putErr == nil {
			_ = o.store.InsertSBOMArtifact(ctx, &models.SBOMArtifact{
				ID:             uuid.New(),
				ScanID:         scan.ID,
				RepositoryID:   repo.ID,
				OrganizationID: scan.OrganizationID,
				Format:         "SPDX-JSON-2.3",
				StorageKey:     spdxKey,
				SHA256Checksum: chk,
				ComponentCount: len(deps),
				CreatedAt:      time.Now().UTC(),
			})
		}
	}

	// 4. Vulnerability Scanning & Deduplication
	o.updateScanStep(ctx, scan, models.ScanStatusScanningVulnerabilities, 55, "Scanning for known CVE/GHSA vulnerabilities...")
	vulns, err := o.vulnScanner.ScanDependencies(ctx, job.OrganizationID, job.RepositoryID, job.ScanID, deps)
	if err != nil {
		slog.WarnContext(ctx, "Error during vulnerability scan", "error", err)
	}
	if err := o.store.InsertVulnerabilityFindings(ctx, vulns); err != nil {
		slog.ErrorContext(ctx, "Failed to persist vulnerability findings", "error", err)
	}
	if o.metrics != nil {
		for _, v := range vulns {
			o.metrics.VulnerabilitiesFound.WithLabelValues(string(v.Severity)).Inc()
		}
	}

	// 5. Secret Scanning & Redaction
	o.updateScanStep(ctx, scan, models.ScanStatusScanningSecrets, 70, "Scanning source files for exposed secrets and tokens...")
	secretsFound, err := o.secretScan.ScanDirectory(ctx, job.OrganizationID, job.RepositoryID, job.ScanID, ws.Path)
	if err != nil {
		slog.WarnContext(ctx, "Error during secret scan", "error", err)
	}
	if err := o.store.InsertSecretFindings(ctx, secretsFound); err != nil {
		slog.ErrorContext(ctx, "Failed to persist secret findings", "error", err)
	}
	if o.metrics != nil {
		for _, s := range secretsFound {
			o.metrics.SecretsFound.WithLabelValues(s.RuleID).Inc()
		}
	}

	// 6. License Analysis
	o.updateScanStep(ctx, scan, models.ScanStatusAnalyzingLicenses, 80, "Classifying software licenses & evaluating compliance...")
	orgPolicy, _ := o.store.GetDefaultPolicy(ctx, job.OrganizationID)
	licenseFindings, err := o.licenseClass.AnalyzeDependencies(ctx, job.OrganizationID, job.RepositoryID, job.ScanID, deps, orgPolicy)
	if err != nil {
		slog.WarnContext(ctx, "Error during license analysis", "error", err)
	}
	if err := o.store.InsertLicenseFindings(ctx, licenseFindings); err != nil {
		slog.ErrorContext(ctx, "Failed to persist license findings", "error", err)
	}

	// 7. Calculate Risk Score & Breakdown
	o.updateScanStep(ctx, scan, models.ScanStatusCalculatingRisk, 85, "Computing explainable repository risk score...")
	riskCalc := o.riskEngine.CalculateRisk(vulns, secretsFound, licenseFindings)

	// 8. Policy Evaluation
	o.updateScanStep(ctx, scan, models.ScanStatusEvaluatingPolicies, 90, "Evaluating CI/CD security gate policy...")
	isPR := scan.Trigger == models.ScanTriggerPullRequest
	policyResult := o.policyEngine.Evaluate(orgPolicy, riskCalc.Score, vulns, secretsFound, licenseFindings, isPR)

	_ = o.store.RecordPolicyEvaluation(ctx, scan.ID, policyResult.PolicyID, string(policyResult.Status), policyResult.Violations, policyResult.Warnings)
	if o.metrics != nil {
		o.metrics.PolicyEvaluations.WithLabelValues(string(policyResult.Status)).Inc()
	}

	// 9. Generate Reports (JSON & PDF) & Checksums
	o.updateScanStep(ctx, scan, models.ScanStatusGeneratingReport, 95, "Generating compliance reports and SHA-256 checksums...")
	jsonData, jsonChk, err := o.reportGen.GenerateJSON(repo, scan, riskCalc, policyResult, deps, vulns, secretsFound, licenseFindings)
	if err == nil {
		jsonKey := fmt.Sprintf("reports/%s/%s/security_report.json", repo.ID, scan.ID)
		_, _ = o.storage.Put(ctx, jsonKey, jsonData, "application/json")
		_ = o.store.InsertReport(ctx, &models.SecurityReport{
			ID:             uuid.New(),
			ScanID:         scan.ID,
			RepositoryID:   repo.ID,
			OrganizationID: scan.OrganizationID,
			ReportType:     "JSON",
			StorageKey:     jsonKey,
			SHA256Checksum: jsonChk,
			SchemaVersion:  1,
			CreatedAt:      time.Now().UTC(),
		})
	}

	pdfData, pdfChk, err := o.reportGen.GeneratePDF(ctx, repo, scan, riskCalc, policyResult, deps, vulns, secretsFound, licenseFindings)
	if err == nil {
		pdfKey := fmt.Sprintf("reports/%s/%s/security_report.pdf", repo.ID, scan.ID)
		_, _ = o.storage.Put(ctx, pdfKey, pdfData, "application/pdf")
		_ = o.store.InsertReport(ctx, &models.SecurityReport{
			ID:             uuid.New(),
			ScanID:         scan.ID,
			RepositoryID:   repo.ID,
			OrganizationID: scan.OrganizationID,
			ReportType:     "PDF",
			StorageKey:     pdfKey,
			SHA256Checksum: pdfChk,
			SchemaVersion:  1,
			CreatedAt:      time.Now().UTC(),
		})
	}

	// 10. Update GitHub Checks API
	if o.ghClient != nil && repo.InstallationID > 0 {
		instToken, tokenErr := o.ghClient.GetInstallationToken(ctx, repo.InstallationID)
		if tokenErr == nil {
			_ = o.ghClient.PostCheckRun(
				ctx, instToken, repo.Owner, repo.Name, scan.CommitSHA,
				scan, riskCalc, policyResult, len(vulns), len(secretsFound), len(licenseFindings),
			)
		}
	}

	// 11. Complete Scan
	completedTime := time.Now().UTC()
	durationMs := completedTime.Sub(startTime).Milliseconds()

	scan.Status = models.ScanStatusCompleted
	scan.Progress = 100
	scan.CurrentStep = "Security scan successfully completed"
	scan.RiskScore = riskCalc.Score
	scan.RiskGrade = riskCalc.Grade
	scan.PolicyStatus = string(policyResult.Status)
	scan.CompletedAt = &completedTime
	scan.DurationMs = durationMs

	_ = o.store.UpdateScan(ctx, scan)
	_ = o.store.UpdateRepositoryStats(ctx, repo.OrganizationID, repo.ID, scan.CommitSHA, completedTime, riskCalc.Score, riskCalc.Grade)

	if o.metrics != nil {
		o.metrics.ScansTotal.WithLabelValues("COMPLETED", string(scan.Trigger)).Inc()
		o.metrics.ScanDuration.WithLabelValues("COMPLETED").Observe(float64(durationMs) / 1000.0)
	}

	slog.InfoContext(ctx, "Scan completed successfully",
		"scan_id", scan.ID,
		"risk_score", scan.RiskScore,
		"risk_grade", scan.RiskGrade,
		"policy_status", scan.PolicyStatus,
		"duration_ms", durationMs,
	)

	return nil
}

func (o *Orchestrator) updateScanStep(ctx context.Context, scan *models.Scan, status models.ScanStatus, progress int, step string) {
	now := time.Now().UTC()
	if scan.StartedAt == nil {
		scan.StartedAt = &now
	}
	scan.Status = status
	scan.Progress = progress
	scan.CurrentStep = step
	_ = o.store.UpdateScan(ctx, scan)
}

func (o *Orchestrator) failScan(ctx context.Context, scan *models.Scan, errorMsg string) {
	now := time.Now().UTC()
	scan.Status = models.ScanStatusFailed
	scan.ErrorMessage = errorMsg
	scan.CompletedAt = &now
	_ = o.store.UpdateScan(ctx, scan)

	if o.metrics != nil {
		o.metrics.ScansTotal.WithLabelValues("FAILED", string(scan.Trigger)).Inc()
	}
}
