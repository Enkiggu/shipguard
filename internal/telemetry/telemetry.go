package telemetry

import (
	"context"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	ScansTotal             *prometheus.CounterVec
	ScanDuration           *prometheus.HistogramVec
	DependenciesDiscovered *prometheus.CounterVec
	VulnerabilitiesFound   *prometheus.CounterVec
	SecretsFound           *prometheus.CounterVec
	PolicyEvaluations      *prometheus.CounterVec
	ReportsGenerated       *prometheus.CounterVec
	GitHubAPIRequests      *prometheus.CounterVec
	ActiveScanGauge        prometheus.Gauge
}

var GlobalMetrics *Metrics

func InitMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}

	m := &Metrics{
		ScansTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_scans_total",
				Help: "Total number of repository scans initiated",
			},
			[]string{"status", "trigger"},
		),
		ScanDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "shipguard_scan_duration_seconds",
				Help:    "Duration of repository scans in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"status"},
		),
		DependenciesDiscovered: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_dependencies_discovered_total",
				Help: "Total number of dependencies discovered across scans",
			},
			[]string{"ecosystem"},
		),
		VulnerabilitiesFound: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_vulnerabilities_found_total",
				Help: "Total number of vulnerability findings detected",
			},
			[]string{"severity"},
		),
		SecretsFound: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_secrets_found_total",
				Help: "Total number of secrets detected",
			},
			[]string{"rule_id"},
		),
		PolicyEvaluations: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_policy_evaluations_total",
				Help: "Total security policy evaluations",
			},
			[]string{"status"},
		),
		ReportsGenerated: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_reports_generated_total",
				Help: "Total security reports generated",
			},
			[]string{"type"},
		),
		GitHubAPIRequests: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "shipguard_github_api_requests_total",
				Help: "Total GitHub API requests performed",
			},
			[]string{"endpoint", "status"},
		),
		ActiveScanGauge: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "shipguard_active_scans",
				Help: "Number of scans currently running in worker pool",
			},
		),
	}

	reg.MustRegister(
		m.ScansTotal,
		m.ScanDuration,
		m.DependenciesDiscovered,
		m.VulnerabilitiesFound,
		m.SecretsFound,
		m.PolicyEvaluations,
		m.ReportsGenerated,
		m.GitHubAPIRequests,
		m.ActiveScanGauge,
	)

	GlobalMetrics = m
	return m
}

func Handler() http.Handler {
	return promhttp.Handler()
}

type contextKey string

const traceIDKey contextKey = "traceID"

func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDKey, traceID)
}

func GetTraceID(ctx context.Context) string {
	if val, ok := ctx.Value(traceIDKey).(string); ok {
		return val
	}
	return ""
}
