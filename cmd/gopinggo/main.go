package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Luw17/go-ping-go/internal/api"
	"github.com/Luw17/go-ping-go/internal/auditor"
	"github.com/Luw17/go-ping-go/internal/config"
	"github.com/Luw17/go-ping-go/internal/mcp"
	"github.com/Luw17/go-ping-go/internal/monitor"
	"github.com/Luw17/go-ping-go/internal/notifier"
	"github.com/Luw17/go-ping-go/internal/store/postgres"
)

var version = "dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	switch cmd {
	case "serve":
		if err := runServe(); err != nil {
			fmt.Fprintf(os.Stderr, "gopinggo serve: %v\n", err)
			os.Exit(1)
		}
	case "migrate":
		if err := runMigrate(); err != nil {
			fmt.Fprintf(os.Stderr, "gopinggo migrate: %v\n", err)
			os.Exit(1)
		}
	case "audit":
		if err := runAuditCLI(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "gopinggo audit: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Printf("gopinggo %s\n", version)
	case "help", "-h", "--help":
		fmt.Printf("usage: gopinggo [serve|migrate|audit <url> [--json] [--pdf <file.pdf>] [--min-score <N>] [--fail-on-critical] [--sitemap-sample <N>]|version|help]\n")
	default:
		fmt.Fprintf(os.Stderr, "usage: gopinggo [serve|migrate|audit <url> [--json] [--pdf <file.pdf>] [--min-score <N>] [--fail-on-critical] [--sitemap-sample <N>]|version|help]\n")
		os.Exit(2)
	}
}

func runServe() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := newLogger(cfg.LogLevel)
	if strings.TrimSpace(cfg.APIKey) == "" {
		logger.Warn("GOPINGGO_API_KEY is empty; /api/v1, /mcp, and /metrics endpoints are unauthenticated")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := postgres.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := postgres.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	logger.Info("database ready and migrations applied")

	targetRepo := postgres.NewTargetRepo(pool)
	checkRepo := postgres.NewCheckRepo(pool)
	incidentRepo := postgres.NewIncidentRepo(pool)
	auditRepo := postgres.NewAuditRepo(pool)
	alertRepo := postgres.NewAlertChannelRepo(pool)

	dispatcher := notifier.NewDispatcherWithOptions(logger, alertRepo, cfg.AllowPrivateNets)

	prober := monitor.NewHTTPProberWithOptions(cfg.AllowPrivateNets)
	evaluator := monitor.NewEvaluator(
		logger,
		prober,
		targetRepo,
		checkRepo,
		incidentRepo,
		dispatcher,
		cfg.SSLAlertDays,
	)
	monitorScheduler := monitor.NewScheduler(
		logger,
		targetRepo,
		checkRepo,
		evaluator,
		cfg.MonitorWorkers,
		cfg.CheckRetentionDays,
	)

	auditEngine := auditor.NewEngineWithOptions(cfg.AllowPrivateNets)
	auditService := auditor.NewService(logger, auditEngine, targetRepo, auditRepo, dispatcher)
	auditScheduler := auditor.NewScheduler(logger, targetRepo, auditService)

	var bgWG sync.WaitGroup
	bgWG.Add(3)
	go func() {
		defer bgWG.Done()
		dispatcher.Run(ctx)
	}()
	go func() {
		defer bgWG.Done()
		monitorScheduler.Run(ctx)
	}()
	go func() {
		defer bgWG.Done()
		auditScheduler.Run(ctx)
	}()

	mcpServer := mcp.NewServer(mcp.Dependencies{
		Targets:     targetRepo,
		Checks:      checkRepo,
		Incidents:   incidentRepo,
		Audits:      auditRepo,
		AuditRunner: auditService,
		AuditEngine: auditEngine,
		Version:     version,
	})

	apiServer := api.NewServer(api.Dependencies{
		Logger:            logger,
		APIKey:            cfg.APIKey,
		MetricsPublic:     cfg.MetricsPublic,
		Health:            pool,
		Targets:           targetRepo,
		Checks:            checkRepo,
		Incidents:         incidentRepo,
		Audits:            auditRepo,
		AuditRunner:       auditService,
		AlertChannels:     alertRepo,
		AlertTester:       dispatcher,
		DirectAlertSender: dispatcher,
		Publisher:         dispatcher,
		MCPHandler:        mcpServer,
	})
	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gopinggo listening", "addr", cfg.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var serveErr error
	select {
	case serveErr = <-errCh:
		stop()
	case <-ctx.Done():
		logger.Info("shutting down gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		serveErr = httpServer.Shutdown(shutdownCtx)
	}

	bgWG.Wait()
	return serveErr
}

func runMigrate() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := postgres.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := postgres.Migrate(ctx, pool); err != nil {
		return err
	}

	fmt.Println("migrations applied successfully")
	return nil
}

func runAuditCLI(args []string) error {
	var targetURL string
	var pdfOut string
	asJSON := false
	minScore := -1
	failOnCritical := false
	sitemapSample := 5

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--fail-on-critical":
			failOnCritical = true
		case a == "--pdf":
			if i+1 >= len(args) {
				return fmt.Errorf("--pdf requires a file path argument")
			}
			pdfOut = args[i+1]
			i++
		case a == "--min-score":
			if i+1 >= len(args) {
				return fmt.Errorf("--min-score requires an integer between 0 and 100")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 0 || v > 100 {
				return fmt.Errorf("--min-score must be an integer between 0 and 100")
			}
			minScore = v
			i++
		case a == "--sitemap-sample":
			if i+1 >= len(args) {
				return fmt.Errorf("--sitemap-sample requires an integer between 0 and 20")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 0 || v > 20 {
				return fmt.Errorf("--sitemap-sample must be an integer between 0 and 20")
			}
			sitemapSample = v
			i++
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q", a)
		case targetURL == "":
			targetURL = a
		default:
			return fmt.Errorf("unexpected argument %q", a)
		}
	}
	if targetURL == "" {
		return fmt.Errorf("usage: gopinggo audit <url> [--json] [--pdf <file.pdf>] [--min-score <0-100>] [--fail-on-critical] [--sitemap-sample <0-20>]")
	}

	allowPrivate, _ := strconv.ParseBool(os.Getenv("GOPINGGO_ALLOW_PRIVATE_NETS"))
	engine := auditor.NewEngineWithOptions(allowPrivate)
	report, err := engine.RunWithOptions(context.Background(), targetURL, auditor.RunOptions{
		SitemapSample: sitemapSample,
	})
	if err != nil {
		return err
	}

	if pdfOut != "" {
		pdfBytes, err := auditor.RenderPDF(targetURL, "manual", report, nil)
		if err != nil {
			return err
		}
		if err := os.WriteFile(pdfOut, pdfBytes, 0o644); err != nil {
			return fmt.Errorf("write pdf %s: %w", pdfOut, err)
		}
		fmt.Printf("PDF report saved to %s (%d bytes)\n", pdfOut, len(pdfBytes))
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		fmt.Printf("Go Ping Go Audit: %s\n", report.Network.FinalURL)
		fmt.Printf("Status: HTTP %d | HTTPS: %v | Tempo: %dms\n", report.Network.StatusCode, report.Network.UsesHTTPS, report.DurationMS)
		fmt.Printf("Health Score: %d/100 (Rede: %d | Segurança: %d | SEO: %d)\n",
			report.HealthScore, report.NetworkScore, report.SecurityScore, report.SEOScore)
		if len(report.Findings) == 0 {
			fmt.Println("Nenhum problema encontrado.")
		} else {
			fmt.Printf("\nAchados (%d):\n", len(report.Findings))
			for _, f := range report.Findings {
				fmt.Printf("  [%s] (%s) %s\n", strings.ToUpper(string(f.Severity)), f.Pillar, f.Message)
			}
		}
	}

	// CI/CD quality gates
	if minScore >= 0 && int(report.HealthScore) < minScore {
		return fmt.Errorf("CI gate failed: health score %d < --min-score %d", report.HealthScore, minScore)
	}
	if failOnCritical {
		criticalCount := 0
		for _, f := range report.Findings {
			if f.Severity == auditor.SeverityCritical {
				criticalCount++
			}
		}
		if criticalCount > 0 {
			return fmt.Errorf("CI gate failed: %d critical finding(s) detected", criticalCount)
		}
	}

	return nil
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: lvl,
	}))
}
