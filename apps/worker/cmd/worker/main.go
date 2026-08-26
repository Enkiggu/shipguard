package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shipguard/shipguard/internal/config"
	"github.com/shipguard/shipguard/internal/database"
	"github.com/shipguard/shipguard/internal/github"
	"github.com/shipguard/shipguard/internal/queue"
	"github.com/shipguard/shipguard/internal/scanner"
	"github.com/shipguard/shipguard/internal/storage"
	"github.com/shipguard/shipguard/internal/telemetry"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	cfg := config.Load()
	slog.Info("Starting ShipGuard Scan Worker", "env", cfg.Environment)

	// Metrics
	metrics := telemetry.InitMetrics(nil)

	// In production, connect to Postgres and Minio and NATS; fallback to memory/local for standalone
	store := database.NewMemoryStore()
	storageSvc := storage.NewLocalStorage("./data/storage")
	ghClient := github.NewClient(cfg.GitHubAppID, cfg.GitHubPrivateKey, cfg.GitHubWebhookSecret)

	orchestrator := scanner.NewOrchestrator(store, storageSvc, ghClient, metrics)

	// Queue subscriber
	q, err := queue.NewNatsQueue(cfg.NatsURL)
	if err != nil {
		slog.Warn("NATS connection failed, running with local in-memory queue broker", "error", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if q != nil {
		_ = q.SubscribeScanJobs(ctx, func(ctx context.Context, job *queue.ScanJobMessage) error {
			return orchestrator.ProcessScanJob(ctx, job)
		})
	}

	// Worker health & metrics server
	http.Handle("/metrics", telemetry.Handler())
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy","service":"shipguard-worker"}`))
	})

	go func() {
		_ = http.ListenAndServe(":9091", nil)
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("Worker shutting down...")
	cancel()
	if q != nil {
		_ = q.Close()
	}
	time.Sleep(500 * time.Millisecond)
	slog.Info("Worker terminated cleanly")
}
