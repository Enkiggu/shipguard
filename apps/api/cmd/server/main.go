package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/google/uuid"
	"github.com/shipguard/shipguard/apps/api/handlers"
	"github.com/shipguard/shipguard/internal/audit"
	"github.com/shipguard/shipguard/internal/auth"
	"github.com/shipguard/shipguard/internal/config"
	"github.com/shipguard/shipguard/internal/database"
	"github.com/shipguard/shipguard/internal/github"
	"github.com/shipguard/shipguard/internal/queue"
	"github.com/shipguard/shipguard/internal/ratelimit"
	"github.com/shipguard/shipguard/internal/storage"
	"github.com/shipguard/shipguard/internal/telemetry"
	"github.com/shipguard/shipguard/pkg/models"
)

func main() {
	// Initialize structured logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	cfg := config.Load()
	slog.Info("Starting ShipGuard API Server", "port", cfg.Port, "env", cfg.Environment)

	// Telemetry & Metrics
	metrics := telemetry.InitMetrics(nil)

	// Repositories & Storage
	store := database.NewMemoryStore() // In-memory high performance store with tenant isolation
	storageSvc := storage.NewLocalStorage("./data/storage")
	queueSvc := queue.NewMemoryQueue(1000)
	authSvc := auth.NewAuthService(cfg.JWTSecret)

	// Seed non-sensitive demonstration data. A demo user is created only when configured.
	seedInitialData(store, authSvc, cfg.DemoPassword)

	// Services
	auditSvc := audit.NewService(store)
	ghClient := github.NewClient(cfg.GitHubAppID, cfg.GitHubPrivateKey, cfg.GitHubWebhookSecret)

	// Rate Limiter
	memLimiter := ratelimit.NewMemoryLimiter()

	// Handlers
	h := handlers.NewHandler(store, storageSvc, queueSvc, authSvc, auditSvc, ghClient)

	// Router setup
	r := chi.NewRouter()

	// Base middlewares
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))

	// CORS
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   cfg.AllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token", "X-Hub-Signature-256", "X-GitHub-Delivery", "X-GitHub-Event"},
		ExposedHeaders:   []string{"Link", "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-Checksum-SHA256", "Content-Disposition"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Health & Metrics probes
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy","service":"shipguard-api","version":"1.0.0"}`))
	})
	r.Handle("/metrics", telemetry.Handler())

	// Public Routes
	r.Route("/api", func(r chi.Router) {
		// Rate limit public auth routes: 20 req / minute
		r.With(ratelimit.Middleware(memLimiter, 20, time.Minute, func(req *http.Request) string {
			return req.RemoteAddr
		})).Group(func(r chi.Router) {
			r.Post("/auth/register", h.Register)
			r.Post("/auth/login", h.Login)
		})

		// GitHub Webhooks: rate limit 120 req / minute
		r.With(ratelimit.Middleware(memLimiter, 120, time.Minute, func(req *http.Request) string {
			return "webhook:" + req.RemoteAddr
		})).Post("/webhooks/github", h.HandleGitHubWebhook)

		// Protected SaaS API Routes
		r.Group(func(r chi.Router) {
			r.Use(authSvc.Middleware)

			r.Get("/auth/me", h.GetCurrentUser)
			r.Get("/dashboard/stats", h.DashboardStats)

			// Repositories
			r.Get("/repositories", h.ListRepositories)
			r.Get("/repositories/{id}", h.GetRepository)
			r.Get("/repositories/{id}/scans", h.ListScans)
			r.Post("/repositories/{id}/scans", h.TriggerScan)

			// Scans, SBOMs & Reports
			r.Get("/scans/{id}", h.GetScan)
			r.Get("/scans/{id}/sbom", h.GetSBOM)
			r.Get("/scans/{id}/report", h.GetReport)
			r.Get("/scans/compare", h.CompareScans)

			// Global Findings & Triage
			r.Get("/findings", h.ListFindings)
			r.Post("/findings/{id}/suppress", auth.RequireRole(models.RoleSecurityEngineer, models.RoleAdmin)(http.HandlerFunc(h.SuppressFinding)).ServeHTTP)

			// Security Policies
			r.Get("/policies", h.ListPolicies)
			r.Put("/policies/{id}", auth.RequireRole(models.RoleSecurityEngineer, models.RoleAdmin)(http.HandlerFunc(h.UpdatePolicy)).ServeHTTP)

			// Compliance Reports
			r.Get("/reports", h.ListReports)

			// Settings & Audit Trail
			r.Get("/settings/members", h.ListMembers)
			r.Get("/settings/audit", h.ListAuditLogs)
		})
	})

	server := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		slog.Info("Server listening for HTTP requests", "address", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Server error", "error", err)
			os.Exit(1)
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("Shutting down server gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		slog.Error("Server forced to shutdown", "error", err)
	}

	slog.Info("ShipGuard API Server exited cleanly")
	_ = metrics
}

func seedInitialData(store *database.MemoryStore, authSvc *auth.AuthService, demoPassword string) {
	ctx := context.Background()

	orgID := uuid.MustParse("00000000-0000-0000-0000-000000000001")
	org := &models.Organization{
		ID:        orgID,
		Name:      "Acme Enterprise Security",
		Slug:      "acme-enterprise",
		CreatedAt: time.Now().Add(-30 * 24 * time.Hour),
		UpdatedAt: time.Now().UTC(),
	}
	_ = store.CreateOrganization(ctx, org)

	if demoPassword != "" {
		userID := uuid.MustParse("00000000-0000-0000-0000-000000000002")
		user := &models.User{
			ID:        userID,
			Email:     "secops@acme.com",
			Name:      "Security Lead",
			CreatedAt: time.Now().Add(-30 * 24 * time.Hour),
			UpdatedAt: time.Now().UTC(),
		}
		hash, _ := authSvc.HashPassword(demoPassword)
		_ = store.CreateUser(ctx, user, hash)

		_ = store.CreateMembership(ctx, &models.Membership{
			ID:             uuid.New(),
			OrganizationID: orgID,
			UserID:         userID,
			Role:           models.RoleOwner,
			CreatedAt:      time.Now().Add(-30 * 24 * time.Hour),
		})
	}

	// Add 4 realistic enterprise repositories
	repos := []struct {
		ID        string
		Name      string
		FullName  string
		Lang      string
		RiskScore int
		RiskGrade string
		Commit    string
	}{
		{
			ID:        "11111111-1111-1111-1111-111111111111",
			Name:      "payments-api",
			FullName:  "acme/payments-api",
			Lang:      "Go",
			RiskScore: 12,
			RiskGrade: "A",
			Commit:    "a1b2c3d4e5f678901234567890abcdef12345678",
		},
		{
			ID:        "22222222-2222-2222-2222-222222222222",
			Name:      "customer-portal",
			FullName:  "acme/customer-portal",
			Lang:      "TypeScript",
			RiskScore: 48,
			RiskGrade: "C",
			Commit:    "c3d4e5f6a7b8901234567890abcdef1234567890",
		},
		{
			ID:        "33333333-3333-3333-3333-333333333333",
			Name:      "legacy-auth-service",
			FullName:  "acme/legacy-auth-service",
			Lang:      "Java",
			RiskScore: 88,
			RiskGrade: "F",
			Commit:    "e5f6a7b8c9d01234567890abcdef123456789012",
		},
		{
			ID:        "44444444-4444-4444-4444-444444444444",
			Name:      "analytics-worker",
			FullName:  "acme/analytics-worker",
			Lang:      "Python",
			RiskScore: 28,
			RiskGrade: "B",
			Commit:    "f7a8b9c0d1e234567890abcdef12345678901234",
		},
	}

	for _, r := range repos {
		repoID := uuid.MustParse(r.ID)
		lastScan := time.Now().Add(-2 * time.Hour)
		repoObj := &models.Repository{
			ID:                 repoID,
			OrganizationID:     orgID,
			InstallationID:     123456,
			GitHubRepositoryID: int64(repoID.ID()),
			Owner:              "acme",
			Name:               r.Name,
			FullName:           r.FullName,
			DefaultBranch:      "main",
			Visibility:         "private",
			Language:           r.Lang,
			Archived:           false,
			LastCommitSHA:      r.Commit,
			LastScanAt:         &lastScan,
			RiskScore:          r.RiskScore,
			RiskGrade:          r.RiskGrade,
			CreatedAt:          time.Now().Add(-20 * 24 * time.Hour),
			UpdatedAt:          time.Now().UTC(),
		}
		_ = store.CreateRepository(ctx, repoObj)

		// Seed a completed scan
		scanID := uuid.New()
		completedAt := time.Now().Add(-1 * time.Hour)
		scanObj := &models.Scan{
			ID:             scanID,
			OrganizationID: orgID,
			RepositoryID:   repoID,
			CommitSHA:      r.Commit,
			Branch:         "main",
			Trigger:        models.ScanTriggerPush,
			TriggeredBy:    "github-actions[bot]",
			Status:         models.ScanStatusCompleted,
			Progress:       100,
			CurrentStep:    "Security scan successfully completed",
			RiskScore:      r.RiskScore,
			RiskGrade:      r.RiskGrade,
			PolicyStatus:   "PASS",
			QueuedAt:       time.Now().Add(-70 * time.Minute),
			StartedAt:      &lastScan,
			CompletedAt:    &completedAt,
			DurationMs:     4250,
		}
		if r.RiskGrade == "F" {
			scanObj.PolicyStatus = "FAIL"
		} else if r.RiskGrade == "C" {
			scanObj.PolicyStatus = "WARN"
		}
		_ = store.CreateScan(ctx, scanObj)

		// Add sample findings for realistic scenarios
		if r.Name == "legacy-auth-service" {
			cvss := 9.8
			_ = store.InsertVulnerabilityFindings(ctx, []*models.VulnerabilityFinding{
				{
					ID:               uuid.New(),
					OrganizationID:   orgID,
					RepositoryID:     repoID,
					ScanID:           scanID,
					PackageName:      "log4j-core",
					InstalledVersion: "2.14.1",
					Ecosystem:        "maven",
					PackageURL:       "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
					VulnerabilityID:  "CVE-2021-44228",
					Aliases:          []string{"GHSA-j2ge-4hdp-ghjc", "Log4Shell"},
					Severity:         models.SeverityCritical,
					CVSSScore:        &cvss,
					CVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
					Summary:          "Apache Log4j2 JNDI Remote Code Execution (Log4Shell)",
					Description:      "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints.",
					AffectedRange:    "< 2.15.0",
					FixedVersion:     "2.15.0",
					Source:           "OSV / NVD",
					Status:           models.FindingStatusOpen,
					Fingerprint:      "log4j-log4shell-fingerprint-98",
					CreatedAt:        time.Now().Add(-1 * time.Hour),
					UpdatedAt:        time.Now().UTC(),
				},
			})

			_ = store.InsertSecretFindings(ctx, []*models.SecretFinding{
				{
					ID:             uuid.New(),
					OrganizationID: orgID,
					RepositoryID:   repoID,
					ScanID:         scanID,
					RuleID:         "aws-access-token",
					Description:    "AWS Access Key ID credential",
					File:           "src/main/resources/application.properties",
					StartLine:      42,
					EndLine:        42,
					Fingerprint:    "sec-aws-access-key-fp-11",
					RedactedValue:  "AKIA1234****************WXYZ",
					Entropy:        3.85,
					Status:         models.FindingStatusOpen,
					CreatedAt:      time.Now().Add(-1 * time.Hour),
				},
			})

			_ = store.InsertLicenseFindings(ctx, []*models.LicenseFinding{
				{
					ID:             uuid.New(),
					OrganizationID: orgID,
					RepositoryID:   repoID,
					ScanID:         scanID,
					PackageName:    "gpl-crypto-utils",
					PackageVersion: "1.2.0",
					PackageURL:     "pkg:maven/org.crypto/gpl-crypto-utils@1.2.0",
					SPDXID:         "GPL-3.0-only",
					Category:       models.LicenseForbidden,
					SourceFile:     "pom.xml",
					CreatedAt:      time.Now().Add(-1 * time.Hour),
				},
			})
		} else if r.Name == "customer-portal" {
			cvss := 7.5
			_ = store.InsertVulnerabilityFindings(ctx, []*models.VulnerabilityFinding{
				{
					ID:               uuid.New(),
					OrganizationID:   orgID,
					RepositoryID:     repoID,
					ScanID:           scanID,
					PackageName:      "axios",
					InstalledVersion: "0.21.1",
					Ecosystem:        "npm",
					PackageURL:       "pkg:npm/axios@0.21.1",
					VulnerabilityID:  "CVE-2023-45857",
					Aliases:          []string{"GHSA-wf5p-g6vw-rhxx"},
					Severity:         models.SeverityHigh,
					CVSSScore:        &cvss,
					CVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					Summary:          "Axios Server-Side Request Forgery / Cross-Site Request Header Leakage",
					Description:      "Axios is vulnerable to cross-site request leakage during redirects where sensitive headers are forwarded.",
					AffectedRange:    "< 1.6.0",
					FixedVersion:     "1.6.0",
					Source:           "OSV",
					Status:           models.FindingStatusOpen,
					Fingerprint:      "axios-cve-2023-45857-fp",
					CreatedAt:        time.Now().Add(-1 * time.Hour),
					UpdatedAt:        time.Now().UTC(),
				},
			})
		}
	}
}
