package api

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
	"github.com/Luw17/go-ping-go/internal/web"
)

// HealthChecker verifies backing dependencies (e.g., PostgreSQL).
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// Dependencies groups repositories and services required by the HTTP server.
type Dependencies struct {
	Logger            *slog.Logger
	APIKey            string
	MetricsPublic     bool
	Health            HealthChecker
	Targets           domain.TargetRepository
	Checks            domain.CheckRepository
	Incidents         domain.IncidentRepository
	Audits            domain.AuditRepository
	AuditRunner       AuditRunner
	AlertChannels     domain.AlertChannelRepository
	AlertTester       AlertTester
	DirectAlertSender DirectAlertSender
	Publisher         domain.EventPublisher
	MCPHandler        http.Handler
}

// Server exposes the Go Ping Go HTTP API using stdlib net/http.
type Server struct {
	logger            *slog.Logger
	apiKey            string
	metricsPublic     bool
	health            HealthChecker
	targets           domain.TargetRepository
	checks            domain.CheckRepository
	incidents         domain.IncidentRepository
	audits            domain.AuditRepository
	auditRunner       AuditRunner
	alertChannels     domain.AlertChannelRepository
	alertTester       AlertTester
	directAlertSender DirectAlertSender
	publisher         domain.EventPublisher
	mcpHandler        http.Handler
	mux               *http.ServeMux
}

func NewServer(deps Dependencies) *Server {
	s := &Server{
		logger:            deps.Logger,
		apiKey:            deps.APIKey,
		metricsPublic:     deps.MetricsPublic,
		health:            deps.Health,
		targets:           deps.Targets,
		checks:            deps.Checks,
		incidents:         deps.Incidents,
		audits:            deps.Audits,
		auditRunner:       deps.AuditRunner,
		alertChannels:     deps.AlertChannels,
		alertTester:       deps.AlertTester,
		directAlertSender: deps.DirectAlertSender,
		publisher:         deps.Publisher,
		mcpHandler:        deps.MCPHandler,
		mux:               http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.recoverer(s.securityHeaders(s.requestLogger(s.mux)))
}

func (s *Server) routes() {
	// Public routes & embedded UI
	web.RegisterRoutes(s.mux)
	s.mux.HandleFunc("GET /health", s.handleHealth)
	if s.metricsPublic {
		s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	} else {
		s.mux.Handle("GET /metrics", s.apiKeyAuth(http.HandlerFunc(s.handleMetrics)))
	}
	s.mux.HandleFunc("GET /status", s.handlePublicStatus)
	s.mux.HandleFunc("GET /status/{slug}", s.handlePublicStatusBySlug)
	s.mux.HandleFunc("GET /badge/{slug}", s.handlePublicBadge)
	s.mux.HandleFunc("GET /heartbeat/{token}", s.handleHeartbeatPing)
	s.mux.HandleFunc("POST /heartbeat/{token}", s.handleHeartbeatPing)

	// Protected native MCP Server (Streamable HTTP JSON-RPC 2.0)
	if s.mcpHandler != nil {
		s.mux.Handle("POST /mcp", s.apiKeyAuth(s.mcpHandler))
	}

	// Protected API v1 routes
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "pong"})
	})
	apiMux.HandleFunc("GET /api/v1/targets", s.handleListTargets)
	apiMux.HandleFunc("POST /api/v1/targets", s.handleCreateTarget)
	apiMux.HandleFunc("GET /api/v1/targets/{id}", s.handleGetTarget)
	apiMux.HandleFunc("PUT /api/v1/targets/{id}", s.handleUpdateTarget)
	apiMux.HandleFunc("DELETE /api/v1/targets/{id}", s.handleDeleteTarget)
	apiMux.HandleFunc("GET /api/v1/targets/{id}/checks", s.handleListTargetChecks)
	apiMux.HandleFunc("GET /api/v1/targets/{id}/uptime", s.handleTargetUptime)
	apiMux.HandleFunc("GET /api/v1/targets/{id}/daily-uptime", s.handleTargetDailyUptime)
	apiMux.HandleFunc("GET /api/v1/targets/{id}/incidents", s.handleListTargetIncidents)
	apiMux.HandleFunc("GET /api/v1/incidents", s.handleListIncidents)
	apiMux.HandleFunc("POST /api/v1/targets/{id}/audits", s.handleTriggerAudit)
	apiMux.HandleFunc("GET /api/v1/targets/{id}/audits", s.handleListTargetAudits)
	apiMux.HandleFunc("GET /api/v1/audits/{id}", s.handleGetAudit)
	apiMux.HandleFunc("GET /api/v1/audits/{id}/diff", s.handleAuditDiff)
	apiMux.HandleFunc("GET /api/v1/audits/{id}/pdf", s.handleAuditPDF)
	apiMux.HandleFunc("POST /api/v1/audits/{id}/notify", s.handleNotifyAudit)
	apiMux.HandleFunc("GET /api/v1/alert-channels", s.handleListAlertChannels)
	apiMux.HandleFunc("POST /api/v1/alert-channels", s.handleCreateAlertChannel)
	apiMux.HandleFunc("GET /api/v1/alert-channels/{id}", s.handleGetAlertChannel)
	apiMux.HandleFunc("PUT /api/v1/alert-channels/{id}", s.handleUpdateAlertChannel)
	apiMux.HandleFunc("DELETE /api/v1/alert-channels/{id}", s.handleDeleteAlertChannel)
	apiMux.HandleFunc("POST /api/v1/alert-channels/{id}/test", s.handleTestAlertChannel)

	s.mux.Handle("/api/v1/", s.apiKeyAuth(apiMux))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if s.health != nil {
		if err := s.health.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status": "unhealthy",
				"error":  "database unreachable",
			})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("http panic recovered",
					"panic", rec,
					"path", r.URL.Path,
					"stack", string(debug.Stack()),
				)
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		s.logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) apiKeyAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey == "" {
			next.ServeHTTP(w, r)
			return
		}

		var token string
		if auth := r.Header.Get("Authorization"); auth != "" {
			if bearer, ok := strings.CutPrefix(auth, "Bearer "); ok {
				token = strings.TrimSpace(bearer)
			}
		}
		if token == "" {
			token = strings.TrimSpace(r.Header.Get("X-API-Key"))
		}

		if subtle.ConstantTimeCompare([]byte(token), []byte(s.apiKey)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}
