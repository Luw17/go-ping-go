package auditor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// Service orchestrates running audits for persisted targets, comparing regressions,
// saving JSONB reports, and emitting regression notifications.
type Service struct {
	logger    *slog.Logger
	engine    *Engine
	targets   domain.TargetRepository
	audits    domain.AuditRepository
	publisher domain.EventPublisher
}

func NewService(
	logger *slog.Logger,
	engine *Engine,
	targets domain.TargetRepository,
	audits domain.AuditRepository,
	publisher domain.EventPublisher,
) *Service {
	return &Service{
		logger:    logger,
		engine:    engine,
		targets:   targets,
		audits:    audits,
		publisher: publisher,
	}
}

// RunForTarget executes an audit for target, persists the result, updates target metadata,
// and publishes an alert event if new regressions are detected.
func (s *Service) RunForTarget(ctx context.Context, target domain.Target, trigger domain.AuditTrigger) (domain.Audit, error) {
	now := time.Now().UTC()
	hours := target.AuditIntervalHours
	if hours < 1 {
		hours = 24
	}
	nextAuditAt := now.Add(time.Duration(hours) * time.Hour)

	prevAudit, err := s.audits.GetLatestCompletedByTarget(ctx, target.ID)
	if err != nil {
		s.logger.Warn("load previous audit failed", "target_id", target.ID, "error", err)
	}

	report, runErr := s.engine.Run(ctx, target.URL, target.Headers)
	if runErr != nil {
		errMsg := runErr.Error()
		failed, saveErr := s.audits.Create(ctx, domain.Audit{
			TargetID:     target.ID,
			TriggerType:  trigger,
			Status:       domain.AuditStatusFailed,
			ErrorMessage: &errMsg,
		})
		if saveErr != nil {
			return domain.Audit{}, fmt.Errorf("audit failed (%v) and save failed: %w", runErr, saveErr)
		}
		_ = s.targets.UpdateAuditState(ctx, target.ID, nil, now, nextAuditAt)
		return failed, nil
	}

	regressions := []Regression{}
	if prevAudit != nil && len(prevAudit.Report) > 0 {
		var prevReport Report
		if err := json.Unmarshal(prevAudit.Report, &prevReport); err == nil {
			regressions = DetectRegressions(prevReport, report)
		}
	}

	reportJSON, err := json.Marshal(report)
	if err != nil {
		return domain.Audit{}, fmt.Errorf("marshal audit report: %w", err)
	}
	regsJSON, err := json.Marshal(regressions)
	if err != nil {
		return domain.Audit{}, fmt.Errorf("marshal regressions: %w", err)
	}

	health := report.HealthScore
	netScore := report.NetworkScore
	secScore := report.SecurityScore
	seoScore := report.SEOScore
	durMS := report.DurationMS

	saved, err := s.audits.Create(ctx, domain.Audit{
		TargetID:       target.ID,
		TriggerType:    trigger,
		Status:         domain.AuditStatusCompleted,
		HealthScore:    &health,
		NetworkScore:   &netScore,
		SecurityScore:  &secScore,
		SEOScore:       &seoScore,
		HasRegressions: len(regressions) > 0,
		Report:         reportJSON,
		Regressions:    regsJSON,
		DurationMS:     &durMS,
	})
	if err != nil {
		return domain.Audit{}, fmt.Errorf("save audit: %w", err)
	}

	if err := s.targets.UpdateAuditState(ctx, target.ID, &health, now, nextAuditAt); err != nil {
		s.logger.Error("update target audit state failed", "target_id", target.ID, "error", err)
	}

	if len(regressions) > 0 && s.publisher != nil {
		msgs := make([]string, 0, len(regressions))
		for _, reg := range regressions {
			msgs = append(msgs, reg.Message)
		}
		s.publisher.Publish(ctx, domain.NotificationEvent{
			Type:       domain.AlertEventAuditRegression,
			Target:     target,
			Message:    fmt.Sprintf("Audit regressions on %s (%s) [score %d/100]: %s", target.Name, target.URL, health, strings.Join(msgs, "; ")),
			OccurredAt: now,
		})
	}

	return saved, nil
}

// Scheduler periodically runs scheduled audits for active targets.
type Scheduler struct {
	logger       *slog.Logger
	targets      domain.TargetRepository
	service      *Service
	pollInterval time.Duration
}

func NewScheduler(logger *slog.Logger, targets domain.TargetRepository, service *Service) *Scheduler {
	return &Scheduler{
		logger:       logger,
		targets:      targets,
		service:      service,
		pollInterval: 1 * time.Minute,
	}
}

func (s *Scheduler) Run(ctx context.Context) {
	s.logger.Info("audit scheduler started", "poll_interval", s.pollInterval.String())
	ticker := time.NewTicker(s.pollInterval)
	defer ticker.Stop()

	s.runDue(ctx)

	for {
		select {
		case <-ctx.Done():
			s.logger.Info("audit scheduler stopped")
			return
		case <-ticker.C:
			s.runDue(ctx)
		}
	}
}

func (s *Scheduler) runDue(ctx context.Context) {
	due, err := s.targets.ClaimDueForAudit(ctx, 5)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Error("claim due audits failed", "error", err)
		}
		return
	}

	for _, target := range due {
		if ctx.Err() != nil {
			return
		}
		audit, err := s.service.RunForTarget(ctx, target, domain.AuditTriggerScheduled)
		if err != nil {
			s.logger.Error("scheduled audit failed", "target_id", target.ID, "error", err)
			continue
		}
		s.logger.Info("scheduled audit finished",
			"target_id", target.ID,
			"target", target.Name,
			"status", audit.Status,
			"score", audit.HealthScore,
			"regressions", audit.HasRegressions,
		)
	}
}
