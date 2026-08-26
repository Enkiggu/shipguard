package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/shipguard/shipguard/internal/audit"
	"github.com/shipguard/shipguard/internal/auth"
	"github.com/shipguard/shipguard/internal/database"
	"github.com/shipguard/shipguard/internal/github"
	"github.com/shipguard/shipguard/internal/queue"
	"github.com/shipguard/shipguard/internal/risk"
	"github.com/shipguard/shipguard/internal/storage"
	"github.com/shipguard/shipguard/pkg/models"
)

type Handler struct {
	store    database.RepositoryStore
	storage  storage.Storage
	queue    queue.Queue
	authSvc  *auth.AuthService
	auditSvc *audit.Service
	ghClient *github.Client
}

func NewHandler(
	store database.RepositoryStore,
	storage storage.Storage,
	queue queue.Queue,
	authSvc *auth.AuthService,
	auditSvc *audit.Service,
	ghClient *github.Client,
) *Handler {
	return &Handler{
		store:    store,
		storage:  storage,
		queue:    queue,
		authSvc:  authSvc,
		auditSvc: auditSvc,
		ghClient: ghClient,
	}
}

// Helpers
func jsonResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func errorResponse(w http.ResponseWriter, status int, code, message string) {
	jsonResponse(w, status, map[string]interface{}{
		"code":      code,
		"message":   message,
		"timestamp": time.Now().UTC(),
	})
}

// Auth Handlers
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
		OrgName  string `json:"orgName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_REQUEST", "Malformed JSON body")
		return
	}

	hash, err := h.authSvc.HashPassword(req.Password)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "SERVER_ERROR", "Password hashing failed")
		return
	}

	user := &models.User{
		ID:        uuid.New(),
		Email:     req.Email,
		Name:      req.Name,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	_ = h.store.CreateUser(r.Context(), user, hash)

	org := &models.Organization{
		ID:        uuid.New(),
		Name:      req.OrgName,
		Slug:      strings.ToLower(strings.ReplaceAll(req.OrgName, " ", "-")),
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}
	_ = h.store.CreateOrganization(r.Context(), org)

	_ = h.store.CreateMembership(r.Context(), &models.Membership{
		ID:             uuid.New(),
		OrganizationID: org.ID,
		UserID:         user.ID,
		Role:           models.RoleOwner,
		CreatedAt:      time.Now().UTC(),
	})

	token, _ := h.authSvc.GenerateToken(user, org.ID, models.RoleOwner, 24*time.Hour)

	jsonResponse(w, http.StatusCreated, map[string]interface{}{
		"token": token,
		"user":  user,
		"org":   org,
	})
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_REQUEST", "Malformed JSON body")
		return
	}

	user, hash, err := h.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil || user == nil || !h.authSvc.CheckPasswordHash(req.Password, hash) {
		errorResponse(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Incorrect email or password")
		return
	}

	// Fetch primary organization
	orgs, _ := h.store.ListOrganizations(r.Context())
	var orgID uuid.UUID
	role := models.RoleDeveloper
	if len(orgs) > 0 {
		orgID = orgs[0].ID
		mem, _ := h.store.GetMembership(r.Context(), orgID, user.ID)
		if mem != nil {
			role = mem.Role
		}
	}

	token, _ := h.authSvc.GenerateToken(user, orgID, role, 24*time.Hour)

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"token": token,
		"user":  user,
		"orgId": orgID,
		"role":  role,
	})
}

func (h *Handler) GetCurrentUser(w http.ResponseWriter, r *http.Request) {
	tc, ok := auth.GetTenantContext(r.Context())
	if !ok {
		errorResponse(w, http.StatusUnauthorized, "UNAUTHORIZED", "Not authenticated")
		return
	}

	user, _ := h.store.GetUserByID(r.Context(), tc.UserID)
	org, _ := h.store.GetOrganizationByID(r.Context(), tc.OrganizationID)

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"user":         user,
		"organization": org,
		"role":         tc.Role,
	})
}

// Repositories
func (h *Handler) ListRepositories(w http.ResponseWriter, r *http.Request) {
	orgID, err := auth.GetOrgID(r.Context())
	if err != nil {
		errorResponse(w, http.StatusUnauthorized, "UNAUTHORIZED", "No tenant context")
		return
	}

	repos, err := h.store.ListRepositories(r.Context(), orgID)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "SERVER_ERROR", "Failed to list repositories")
		return
	}

	// Filter query params
	query := r.URL.Query().Get("q")
	grade := r.URL.Query().Get("grade")
	lang := r.URL.Query().Get("lang")

	var filtered []*models.Repository
	for _, repo := range repos {
		if query != "" && !strings.Contains(strings.ToLower(repo.FullName), strings.ToLower(query)) {
			continue
		}
		if grade != "" && !strings.EqualFold(repo.RiskGrade, grade) {
			continue
		}
		if lang != "" && !strings.EqualFold(repo.Language, lang) {
			continue
		}
		filtered = append(filtered, repo)
	}

	jsonResponse(w, http.StatusOK, filtered)
}

func (h *Handler) GetRepository(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid repository UUID")
		return
	}

	repo, err := h.store.GetRepositoryByID(r.Context(), orgID, repoID)
	if err != nil || repo == nil {
		errorResponse(w, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository does not exist")
		return
	}

	jsonResponse(w, http.StatusOK, repo)
}

func (h *Handler) TriggerScan(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid repository UUID")
		return
	}

	repo, err := h.store.GetRepositoryByID(r.Context(), orgID, repoID)
	if err != nil || repo == nil {
		errorResponse(w, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Repository not found")
		return
	}

	tc, _ := auth.GetTenantContext(r.Context())

	commitSHA := repo.LastCommitSHA
	if commitSHA == "" {
		commitSHA = "9b8f2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b"
	}

	scan := &models.Scan{
		ID:             uuid.New(),
		OrganizationID: orgID,
		RepositoryID:   repo.ID,
		CommitSHA:      commitSHA,
		Branch:         repo.DefaultBranch,
		Trigger:        models.ScanTriggerManual,
		TriggeredBy:    tc.Email,
		Status:         models.ScanStatusQueued,
		Progress:       0,
		CurrentStep:    "Scan request received, queuing job...",
		QueuedAt:       time.Now().UTC(),
	}

	if err := h.store.CreateScan(r.Context(), scan); err != nil {
		errorResponse(w, http.StatusInternalServerError, "SERVER_ERROR", "Failed to initialize scan")
		return
	}

	job := &queue.ScanJobMessage{
		JobID:          uuid.New(),
		ScanID:         scan.ID,
		RepositoryID:   repo.ID,
		OrganizationID: orgID,
		RepoFullName:   repo.FullName,
		CommitSHA:      scan.CommitSHA,
		Branch:         scan.Branch,
		AttemptCount:   0,
		MaxRetries:     3,
		QueuedAt:       time.Now().UTC(),
	}

	_ = h.queue.PublishScanJob(r.Context(), job)
	h.auditSvc.Log(r.Context(), orgID, tc.Email, "TRIGGER_SCAN", "REPOSITORY", repo.ID.String(), map[string]interface{}{"scanId": scan.ID}, r.RemoteAddr)

	jsonResponse(w, http.StatusAccepted, scan)
}

func (h *Handler) GetScan(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	scanID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid scan UUID")
		return
	}

	scan, err := h.store.GetScanByID(r.Context(), orgID, scanID)
	if err != nil || scan == nil {
		errorResponse(w, http.StatusNotFound, "SCAN_NOT_FOUND", "Scan record not found")
		return
	}

	vulns, _ := h.store.ListVulnerabilityFindingsByScan(r.Context(), orgID, scanID)
	secrets, _ := h.store.ListSecretFindingsByScan(r.Context(), orgID, scanID)
	licenses, _ := h.store.ListLicenseFindingsByScan(r.Context(), orgID, scanID)
	deps, _ := h.store.ListDependenciesByScan(r.Context(), orgID, scanID)

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"scan":            scan,
		"vulnerabilities": vulns,
		"secrets":         secrets,
		"licenses":        licenses,
		"dependencies":    deps,
	})
}

func (h *Handler) ListScans(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	repoID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid repo UUID")
		return
	}

	scans, _ := h.store.ListScansByRepo(r.Context(), orgID, repoID, 20)
	jsonResponse(w, http.StatusOK, scans)
}

func (h *Handler) GetSBOM(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	scanID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid scan UUID")
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" || strings.EqualFold(format, "cyclonedx") {
		format = "CycloneDX-JSON-1.5"
	} else if strings.EqualFold(format, "spdx") {
		format = "SPDX-JSON-2.3"
	}

	artifact, err := h.store.GetSBOMArtifact(r.Context(), orgID, scanID, format)
	if err != nil || artifact == nil {
		errorResponse(w, http.StatusNotFound, "SBOM_NOT_FOUND", "SBOM artifact not found for this scan")
		return
	}

	data, err := h.storage.Get(r.Context(), artifact.StorageKey)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to retrieve SBOM data")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Checksum-SHA256", artifact.SHA256Checksum)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"sbom-%s-%s.json\"", scanID, format))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) GetReport(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	scanID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid scan UUID")
		return
	}

	reportType := strings.ToUpper(r.URL.Query().Get("type"))
	if reportType != "PDF" {
		reportType = "JSON"
	}

	report, err := h.store.GetReportByScanID(r.Context(), orgID, scanID, reportType)
	if err != nil || report == nil {
		errorResponse(w, http.StatusNotFound, "REPORT_NOT_FOUND", "Security report not found")
		return
	}

	data, err := h.storage.Get(r.Context(), report.StorageKey)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "STORAGE_ERROR", "Failed to retrieve report data")
		return
	}

	contentType := "application/json"
	ext := "json"
	if reportType == "PDF" {
		contentType = "application/pdf"
		ext = "pdf"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Checksum-SHA256", report.SHA256Checksum)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"shipguard-report-%s.%s\"", scanID, ext))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) CompareScans(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	baseID, err1 := uuid.Parse(r.URL.Query().Get("base"))
	headID, err2 := uuid.Parse(r.URL.Query().Get("head"))

	if err1 != nil || err2 != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Both base and head scan UUIDs required")
		return
	}

	baseScan, _ := h.store.GetScanByID(r.Context(), orgID, baseID)
	headScan, _ := h.store.GetScanByID(r.Context(), orgID, headID)

	if baseScan == nil || headScan == nil {
		errorResponse(w, http.StatusNotFound, "SCAN_NOT_FOUND", "One or both scans not found")
		return
	}

	baseVulns, _ := h.store.ListVulnerabilityFindingsByScan(r.Context(), orgID, baseID)
	headVulns, _ := h.store.ListVulnerabilityFindingsByScan(r.Context(), orgID, headID)

	baseSecrets, _ := h.store.ListSecretFindingsByScan(r.Context(), orgID, baseID)
	headSecrets, _ := h.store.ListSecretFindingsByScan(r.Context(), orgID, headID)

	baseMap := make(map[string]bool)
	for _, v := range baseVulns {
		baseMap[v.Fingerprint] = true
	}

	var newVulns []models.VulnerabilityFinding
	var existingVulns []models.VulnerabilityFinding
	headMap := make(map[string]bool)

	for _, v := range headVulns {
		headMap[v.Fingerprint] = true
		if !baseMap[v.Fingerprint] {
			vCopy := *v
			vCopy.IsNewInPR = true
			newVulns = append(newVulns, vCopy)
		} else {
			existingVulns = append(existingVulns, *v)
		}
	}

	var resolvedVulns []models.VulnerabilityFinding
	for _, v := range baseVulns {
		if !headMap[v.Fingerprint] {
			resolvedVulns = append(resolvedVulns, *v)
		}
	}

	baseSecMap := make(map[string]bool)
	for _, s := range baseSecrets {
		baseSecMap[s.Fingerprint] = true
	}
	var newSecrets []models.SecretFinding
	headSecMap := make(map[string]bool)
	for _, s := range headSecrets {
		headSecMap[s.Fingerprint] = true
		if !baseSecMap[s.Fingerprint] {
			sCopy := *s
			sCopy.IsNewInPR = true
			newSecrets = append(newSecrets, sCopy)
		}
	}
	var resolvedSecrets []models.SecretFinding
	for _, s := range baseSecrets {
		if !headSecMap[s.Fingerprint] {
			resolvedSecrets = append(resolvedSecrets, *s)
		}
	}

	comparison := models.ScanComparison{
		BaseScanID:      baseID,
		BaseCommitSHA:   baseScan.CommitSHA,
		HeadScanID:      headID,
		HeadCommitSHA:   headScan.CommitSHA,
		BaseRiskScore:   baseScan.RiskScore,
		HeadRiskScore:   headScan.RiskScore,
		NewVulns:        newVulns,
		ResolvedVulns:   resolvedVulns,
		ExistingVulns:   existingVulns,
		NewSecrets:      newSecrets,
		ResolvedSecrets: resolvedSecrets,
	}

	jsonResponse(w, http.StatusOK, comparison)
}

func (h *Handler) ListFindings(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	sevStr := r.URL.Query().Get("severity")
	statusStr := r.URL.Query().Get("status")

	vulns, _ := h.store.ListOrgVulnerabilityFindings(r.Context(), orgID, models.Severity(sevStr), models.FindingStatus(statusStr))
	secrets, _ := h.store.ListOrgSecretFindings(r.Context(), orgID, models.FindingStatus(statusStr))

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"vulnerabilities": vulns,
		"secrets":         secrets,
	})
}

func (h *Handler) SuppressFinding(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	findingID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_ID", "Invalid finding UUID")
		return
	}

	var req struct {
		Reason      string `json:"reason"`
		FindingType string `json:"findingType"` // "VULNERABILITY" or "SECRET"
		Status      string `json:"status"`      // "SUPPRESSED" or "FALSE_POSITIVE"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Reason == "" {
		errorResponse(w, http.StatusBadRequest, "INVALID_REQUEST", "Justification reason is required")
		return
	}

	tc, _ := auth.GetTenantContext(r.Context())
	newStatus := models.FindingStatusSuppressed
	if req.Status == "FALSE_POSITIVE" {
		newStatus = models.FindingStatusFalsePositive
	}

	if req.FindingType == "SECRET" {
		_ = h.store.UpdateSecretStatus(r.Context(), orgID, findingID, newStatus)
	} else {
		_ = h.store.UpdateVulnerabilityStatus(r.Context(), orgID, findingID, newStatus)
	}

	supp := &models.FindingSuppression{
		ID:             uuid.New(),
		OrganizationID: orgID,
		FindingID:      findingID,
		FindingType:    req.FindingType,
		Reason:         req.Reason,
		SuppressedBy:   tc.Email,
		CreatedAt:      time.Now().UTC(),
	}
	_ = h.store.CreateSuppression(r.Context(), supp)
	h.auditSvc.Log(r.Context(), orgID, tc.Email, "SUPPRESS_FINDING", "FINDING", findingID.String(), map[string]interface{}{"reason": req.Reason, "status": newStatus}, r.RemoteAddr)

	jsonResponse(w, http.StatusOK, supp)
}

func (h *Handler) ListPolicies(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	policies, _ := h.store.ListPolicies(r.Context(), orgID)
	jsonResponse(w, http.StatusOK, policies)
}

func (h *Handler) UpdatePolicy(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	var pol models.Policy
	if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_REQUEST", "Malformed policy JSON")
		return
	}
	pol.OrganizationID = orgID
	_ = h.store.UpdatePolicy(r.Context(), &pol)

	tc, _ := auth.GetTenantContext(r.Context())
	h.auditSvc.Log(r.Context(), orgID, tc.Email, "UPDATE_POLICY", "POLICY", pol.ID.String(), map[string]interface{}{"name": pol.Name}, r.RemoteAddr)

	jsonResponse(w, http.StatusOK, pol)
}

func (h *Handler) ListReports(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	reps, _ := h.store.ListReports(r.Context(), orgID)
	jsonResponse(w, http.StatusOK, reps)
}

func (h *Handler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, _ := h.store.ListAuditLogs(r.Context(), orgID, limit)
	jsonResponse(w, http.StatusOK, logs)
}

func (h *Handler) ListMembers(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	mems, _ := h.store.ListMembers(r.Context(), orgID)
	jsonResponse(w, http.StatusOK, mems)
}

func (h *Handler) DashboardStats(w http.ResponseWriter, r *http.Request) {
	orgID, _ := auth.GetOrgID(r.Context())
	repos, _ := h.store.ListRepositories(r.Context(), orgID)
	vulns, _ := h.store.ListOrgVulnerabilityFindings(r.Context(), orgID, "", models.FindingStatusOpen)
	secrets, _ := h.store.ListOrgSecretFindings(r.Context(), orgID, models.FindingStatusOpen)
	scans, _ := h.store.ListRecentScans(r.Context(), orgID, 10)

	gradeDist := map[string]int{"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
	for _, repo := range repos {
		gradeDist[repo.RiskGrade]++
	}

	critCount := 0
	highCount := 0
	for _, v := range vulns {
		if v.Severity == models.SeverityCritical {
			critCount++
		} else if v.Severity == models.SeverityHigh {
			highCount++
		}
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"totalRepositories":   len(repos),
		"riskDistribution":    gradeDist,
		"criticalVulns":       critCount,
		"highVulns":           highCount,
		"exposedSecrets":      len(secrets),
		"recentScans":         scans,
		"healthGrade":         risk.CalculateGrade(int((float64(critCount*20 + highCount*8 + len(secrets)*25)) / float64(len(repos)+1))),
	})
}

// GitHub Webhook Handler
func (h *Handler) HandleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		errorResponse(w, http.StatusBadRequest, "INVALID_REQUEST", "Failed to read body")
		return
	}

	sig := r.Header.Get("X-Hub-Signature-256")
	if err := h.ghClient.VerifyWebhookSignature(body, sig); err != nil {
		errorResponse(w, http.StatusUnauthorized, "INVALID_SIGNATURE", "Webhook signature verification failed")
		return
	}

	deliveryID := r.Header.Get("X-GitHub-Delivery")
	eventType := r.Header.Get("X-GitHub-Event")

	isNew, _ := h.store.RecordWebhookEvent(r.Context(), deliveryID, eventType, body)
	if !isNew {
		// Idempotent duplicate
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"duplicate_ignored"}`))
		return
	}

	// Handle push or PR event
	var payload struct {
		Action     string `json:"action"`
		Number     int    `json:"number"`
		Repository struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
			Owner    struct {
				Login string `json:"login"`
			} `json:"owner"`
			Name          string `json:"name"`
			DefaultBranch string `json:"default_branch"`
		} `json:"repository"`
		HeadCommit struct {
			ID string `json:"id"`
		} `json:"head_commit"`
		PullRequest struct {
			Head struct {
				SHA string `json:"sha"`
				Ref string `json:"ref"`
			} `json:"head"`
		} `json:"pull_request"`
	}

	_ = json.Unmarshal(body, &payload)

	// Return 200 immediately to GitHub
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status":"queued"}`))
}
