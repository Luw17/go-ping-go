package monitor

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type stubProber struct {
	results []ProbeResult
	calls   int
}

func (s *stubProber) Probe(_ context.Context, _ domain.Target) ProbeResult {
	idx := s.calls
	if idx >= len(s.results) {
		idx = len(s.results) - 1
	}
	s.calls++
	return s.results[idx]
}

type stubTargetRepo struct {
	domain.TargetRepository
	lastState    *domain.TargetCheckStateUpdate
	sslAlertSent bool
}

func (r *stubTargetRepo) UpdateCheckState(_ context.Context, state domain.TargetCheckStateUpdate) error {
	cp := state
	r.lastState = &cp
	return nil
}

func (r *stubTargetRepo) MarkSSLAlertSent(_ context.Context, _ string, _ time.Time) error {
	r.sslAlertSent = true
	return nil
}

type stubCheckRepo struct {
	domain.CheckRepository
	created []domain.Check
}

func (r *stubCheckRepo) Create(_ context.Context, check domain.Check) (domain.Check, error) {
	r.created = append(r.created, check)
	return check, nil
}

type stubIncidentRepo struct {
	domain.IncidentRepository
	openIncident *domain.Incident
	openCalls    int
	resolveCalls int
}

func (r *stubIncidentRepo) Open(_ context.Context, targetID, cause string, startedAt time.Time) (domain.Incident, bool, error) {
	r.openCalls++
	if r.openIncident != nil {
		return *r.openIncident, false, nil
	}
	inc := domain.Incident{
		ID:        "inc-1",
		TargetID:  targetID,
		Status:    domain.IncidentStatusOpen,
		Cause:     cause,
		StartedAt: startedAt,
	}
	r.openIncident = &inc
	return inc, true, nil
}

func (r *stubIncidentRepo) ResolveOpen(_ context.Context, _ string, resolvedAt time.Time) (*domain.Incident, error) {
	r.resolveCalls++
	if r.openIncident == nil {
		return nil, nil
	}
	inc := *r.openIncident
	inc.Status = domain.IncidentStatusResolved
	inc.ResolvedAt = &resolvedAt
	dur := 42
	inc.DurationSec = &dur
	r.openIncident = nil
	return &inc, nil
}

type stubPublisher struct {
	events []domain.NotificationEvent
}

func (p *stubPublisher) Publish(_ context.Context, event domain.NotificationEvent) {
	p.events = append(p.events, event)
}

func TestEvaluator_RetryPreventsFalsePositive(t *testing.T) {
	errMsg := "connection reset"
	now := time.Now().UTC()
	prober := &stubProber{
		results: []ProbeResult{
			{Status: domain.TargetStatusDown, ErrorMessage: &errMsg, CheckedAt: now},
			{Status: domain.TargetStatusUp, CheckedAt: now},
		},
	}
	targets := &stubTargetRepo{}
	checks := &stubCheckRepo{}
	incidents := &stubIncidentRepo{}
	pub := &stubPublisher{}

	ev := NewEvaluator(slog.New(slog.NewTextHandler(io.Discard, nil)), prober, targets, checks, incidents, pub, 14)
	ev.sleepFn = func(context.Context, time.Duration) bool { return true }

	err := ev.Evaluate(context.Background(), domain.Target{
		ID:               "t-1",
		Name:             "My Site",
		URL:              "https://example.com",
		CheckIntervalSec: 60,
		RetryCount:       2,
		RetryDelaySec:    1,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if prober.calls != 2 {
		t.Fatalf("expected 2 probe attempts, got %d", prober.calls)
	}
	if incidents.openCalls != 0 {
		t.Fatalf("expected no incident opened on transient failure, got %d", incidents.openCalls)
	}
	if len(pub.events) != 0 {
		t.Fatalf("expected no alerts emitted, got %d", len(pub.events))
	}
	if targets.lastState == nil || targets.lastState.Status != domain.TargetStatusUp {
		t.Fatalf("expected final target state UP, got %+v", targets.lastState)
	}
}

func TestEvaluator_DownRecoveryAndSSLExpiry(t *testing.T) {
	now := time.Now().UTC()
	errMsg := "HTTP 502"
	expSoon := now.Add(5 * 24 * time.Hour)

	prober := &stubProber{
		results: []ProbeResult{
			{Status: domain.TargetStatusDown, ErrorMessage: &errMsg, CheckedAt: now},
			{Status: domain.TargetStatusDown, ErrorMessage: &errMsg, CheckedAt: now},
			{Status: domain.TargetStatusUp, TLSExpiresAt: &expSoon, CheckedAt: now.Add(time.Minute)},
		},
	}
	targets := &stubTargetRepo{}
	checks := &stubCheckRepo{}
	incidents := &stubIncidentRepo{}
	pub := &stubPublisher{}

	ev := NewEvaluator(slog.New(slog.NewTextHandler(io.Discard, nil)), prober, targets, checks, incidents, pub, 14)
	ev.sleepFn = func(context.Context, time.Duration) bool { return true }

	target := domain.Target{
		ID:               "t-1",
		Name:             "Prod API",
		URL:              "https://api.example.com",
		CheckIntervalSec: 60,
		RetryCount:       1,
		RetryDelaySec:    1,
	}

	// First evaluation: fails all retries -> opens incident & publishes DOWN
	if err := ev.Evaluate(context.Background(), target); err != nil {
		t.Fatalf("first evaluate failed: %v", err)
	}
	if incidents.openIncident == nil {
		t.Fatalf("expected open incident after confirmed failure")
	}
	if len(pub.events) != 1 || pub.events[0].Type != domain.AlertEventDown {
		t.Fatalf("expected 1 DOWN event, got %+v", pub.events)
	}

	// Second evaluation: recovers + TLS expires in 5 days -> resolves incident + RECOVERY + SSL_EXPIRING
	if err := ev.Evaluate(context.Background(), target); err != nil {
		t.Fatalf("second evaluate failed: %v", err)
	}
	if incidents.openIncident != nil {
		t.Fatalf("expected incident to be resolved")
	}
	if !targets.sslAlertSent {
		t.Fatalf("expected SSL alert to be marked as sent")
	}
	if len(pub.events) != 3 {
		t.Fatalf("expected 3 events (DOWN, RECOVERY, SSL_EXPIRING), got %d", len(pub.events))
	}
	if pub.events[1].Type != domain.AlertEventRecovery {
		t.Fatalf("expected second event RECOVERY, got %s", pub.events[1].Type)
	}
	if pub.events[2].Type != domain.AlertEventSSLExpiring {
		t.Fatalf("expected third event SSL_EXPIRING, got %s", pub.events[2].Type)
	}
}

func TestEvaluator_HeartbeatDoesNotOverwriteLastCheckedAt(t *testing.T) {
	now := time.Now().UTC()
	errMsg := "heartbeat missed"
	prober := &stubProber{
		results: []ProbeResult{
			{Status: domain.TargetStatusDown, ErrorMessage: &errMsg, CheckedAt: now},
		},
	}
	targets := &stubTargetRepo{}
	checks := &stubCheckRepo{}
	incidents := &stubIncidentRepo{}
	pub := &stubPublisher{}

	ev := NewEvaluator(slog.New(slog.NewTextHandler(io.Discard, nil)), prober, targets, checks, incidents, pub, 14)

	oldPing := now.Add(-10 * time.Minute)
	err := ev.Evaluate(context.Background(), domain.Target{
		ID:               "hb-1",
		Name:             "Backup Cron",
		URL:              "heartbeat://backup",
		TargetType:       domain.TargetTypeHeartbeat,
		CheckIntervalSec: 60,
		LastCheckedAt:    &oldPing,
	})
	if err != nil {
		t.Fatalf("evaluate heartbeat failed: %v", err)
	}
	if targets.lastState == nil {
		t.Fatalf("expected state update")
	}
	if targets.lastState.LastCheckedAt != nil {
		t.Fatalf("expected heartbeat evaluation to leave LastCheckedAt nil (preserved in DB), got %v", targets.lastState.LastCheckedAt)
	}
}
