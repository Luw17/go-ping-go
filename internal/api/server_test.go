package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type stubTargets struct {
	domain.TargetRepository
	targets []domain.Target
}

func (s *stubTargets) List(_ context.Context) ([]domain.Target, error) {
	return s.targets, nil
}

func (s *stubTargets) GetBySlug(_ context.Context, slug string) (domain.Target, error) {
	for _, t := range s.targets {
		if t.Slug != nil && *t.Slug == slug {
			return t, nil
		}
	}
	return domain.Target{}, domain.ErrNotFound
}

func (s *stubTargets) GetByHeartbeatToken(_ context.Context, token string) (domain.Target, error) {
	for _, t := range s.targets {
		if t.HeartbeatToken != nil && *t.HeartbeatToken == token {
			return t, nil
		}
	}
	return domain.Target{}, domain.ErrNotFound
}

func (s *stubTargets) UpdateCheckState(_ context.Context, _ domain.TargetCheckStateUpdate) error {
	return nil
}

type stubChecks struct {
	domain.CheckRepository
}

func (s *stubChecks) Create(_ context.Context, c domain.Check) (domain.Check, error) {
	return c, nil
}

func (s *stubChecks) SummaryByTarget(_ context.Context, targetID string, _ time.Time, hours int) (domain.UptimeSummary, error) {
	return domain.UptimeSummary{TargetID: targetID, WindowHours: hours, TotalChecks: 100, UpChecks: 100, UptimePercent: 100}, nil
}

type stubIncidents struct {
	domain.IncidentRepository
}

func (s *stubIncidents) ListRecent(_ context.Context, _ int) ([]domain.Incident, error) {
	return []domain.Incident{}, nil
}

func (s *stubIncidents) ResolveOpen(_ context.Context, _ string, _ time.Time) (*domain.Incident, error) {
	return nil, nil
}

func TestServer_MetricsBadgeAndHeartbeat(t *testing.T) {
	slug := "cms"
	tok := "abc123secret"
	score := int16(92)
	srv := NewServer(Dependencies{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Targets: &stubTargets{
			targets: []domain.Target{
				{
					ID:               "t1",
					Name:             "Go Content Go",
					URL:              "https://cms.luw17.online",
					Slug:             &slug,
					TargetType:       domain.TargetTypeHTTP,
					CurrentStatus:    domain.TargetStatusUp,
					LastAuditScore:   &score,
					IsActive:         true,
					IsPublic:         true,
					CheckIntervalSec: 60,
				},
				{
					ID:               "t2",
					Name:             "Backup Cron",
					URL:              "heartbeat://backup",
					TargetType:       domain.TargetTypeHeartbeat,
					HeartbeatToken:   &tok,
					CurrentStatus:    domain.TargetStatusDown,
					IsActive:         true,
					CheckIntervalSec: 300,
				},
			},
		},
		Checks:    &stubChecks{},
		Incidents: &stubIncidents{},
	})

	// 1. Prometheus /metrics
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `gopinggo_targets_total 2`) || !strings.Contains(body, `gopinggo_target_health_score{id="t1",name="Go Content Go"} 92`) {
		t.Fatalf("unexpected /metrics output:\n%s", body)
	}

	// 2. Embeddable SVG badge /badge/cms.svg
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge/cms.svg", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("expected 200 SVG on /badge/cms.svg, got %d (%s)", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), "UP 100.00%") {
		t.Fatalf("expected UP 100.00%% in badge SVG, got %s", rec.Body.String())
	}

	// 3. Inbound heartbeat ping
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/heartbeat/abc123secret", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("expected 200 ok on /heartbeat, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestServer_AuthStrictBearerMetricsProtectionAndHeaders(t *testing.T) {
	srv := NewServer(Dependencies{
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		APIKey:    "super-secret",
		Targets:   &stubTargets{},
		Checks:    &stubChecks{},
		Incidents: &stubIncidents{},
	})

	// /metrics must require auth by default when APIKey is set
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /metrics without auth, got %d", rec.Code)
	}

	// Security headers must be present
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected security headers, got %+v", rec.Header())
	}

	// Authorization header without "Bearer " prefix must be rejected
	req := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	req.Header.Set("Authorization", "super-secret")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for Authorization without Bearer prefix, got %d", rec.Code)
	}

	// Proper Bearer auth succeeds on /metrics
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer super-secret")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics with Bearer token, got %d", rec.Code)
	}

	// Alert config masking & unmasked merge
	raw := []byte(`{"webhook_url":"https://discord.com/api/webhooks/123/secret","headers":{"Authorization":"Bearer tok"}}`)
	masked := maskConfigJSON(raw)
	if strings.Contains(string(masked), "123/secret") || strings.Contains(string(masked), "Bearer tok") {
		t.Fatalf("expected secrets to be masked, got %s", string(masked))
	}
	merged := mergeMaskedConfig(raw, masked)
	if !strings.Contains(string(merged), "123/secret") || !strings.Contains(string(merged), "Bearer tok") {
		t.Fatalf("expected masked values to restore original secrets on merge, got %s", string(merged))
	}
}
