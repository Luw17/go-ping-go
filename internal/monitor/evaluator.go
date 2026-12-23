package monitor

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// Evaluator runs probes with retries, persists check history, updates target state,
// opens/resolves incidents, and publishes state-change events.
type Evaluator struct {
	logger       *slog.Logger
	prober       Prober
	targets      domain.TargetRepository
	checks       domain.CheckRepository
	incidents    domain.IncidentRepository
	publisher    domain.EventPublisher
	sslAlertDays int
	sleepFn      func(ctx context.Context, d time.Duration) bool
}

func NewEvaluator(
	logger *slog.Logger,
	prober Prober,
	targets domain.TargetRepository,
	checks domain.CheckRepository,
	incidents domain.IncidentRepository,
	publisher domain.EventPublisher,
	sslAlertDays int,
) *Evaluator {
	if sslAlertDays <= 0 {
		sslAlertDays = 14
	}
	return &Evaluator{
		logger:       logger,
		prober:       prober,
		targets:      targets,
		checks:       checks,
		incidents:    incidents,
		publisher:    publisher,
		sslAlertDays: sslAlertDays,
		sleepFn:      sleepWithContext,
	}
}

// Evaluate probes a target (retrying on failure to avoid false positives) and updates state.
func (e *Evaluator) Evaluate(ctx context.Context, target domain.Target) error {
	result := e.probeWithRetry(ctx, target)

	check := domain.Check{
		TargetID:     target.ID,
		Status:       result.Status,
		StatusCode:   result.StatusCode,
		TTFBMS:       result.TTFBMS,
		TotalMS:      result.TotalMS,
		TLSExpiresAt: result.TLSExpiresAt,
		ErrorMessage: result.ErrorMessage,
		CheckedAt:    result.CheckedAt,
	}

	if _, err := e.checks.Create(ctx, check); err != nil {
		return fmt.Errorf("record check: %w", err)
	}

	intervalSec := target.CheckIntervalSec
	if intervalSec < 10 {
		intervalSec = 10
	}
	nextCheckAt := result.CheckedAt.Add(time.Duration(intervalSec) * time.Second)

	consecutiveFailures := 0
	if result.Status == domain.TargetStatusDown {
		consecutiveFailures = target.ConsecutiveFailures + 1
	}

	var lastCheckedAt *time.Time
	if target.TargetType != domain.TargetTypeHeartbeat {
		ts := result.CheckedAt
		lastCheckedAt = &ts
	}

	err := e.targets.UpdateCheckState(ctx, domain.TargetCheckStateUpdate{
		TargetID:            target.ID,
		Status:              result.Status,
		ConsecutiveFailures: consecutiveFailures,
		LastCheckedAt:       lastCheckedAt,
		NextCheckAt:         nextCheckAt,
		SSLExpiresAt:        result.TLSExpiresAt,
	})
	if err != nil {
		return fmt.Errorf("update target state: %w", err)
	}

	inMaintenance := target.IsInMaintenance(result.CheckedAt)

	if result.Status == domain.TargetStatusDown {
		cause := "target unreachable"
		if result.ErrorMessage != nil && *result.ErrorMessage != "" {
			cause = *result.ErrorMessage
		}
		inc, created, err := e.incidents.Open(ctx, target.ID, cause, result.CheckedAt)
		if err != nil {
			return fmt.Errorf("open incident: %w", err)
		}
		if created {
			e.logger.Warn("incident opened",
				"target_id", target.ID,
				"target", target.Name,
				"cause", cause,
				"maintenance", inMaintenance,
			)
			if !inMaintenance {
				e.publish(ctx, domain.NotificationEvent{
					Type:       domain.AlertEventDown,
					Target:     target,
					Incident:   &inc,
					Message:    fmt.Sprintf("%s (%s) is DOWN: %s", target.Name, target.URL, cause),
					OccurredAt: result.CheckedAt,
				})
			}
		}
	} else {
		resolved, err := e.incidents.ResolveOpen(ctx, target.ID, result.CheckedAt)
		if err != nil {
			return fmt.Errorf("resolve incident: %w", err)
		}
		if resolved != nil {
			e.logger.Info("incident resolved",
				"target_id", target.ID,
				"target", target.Name,
				"duration_sec", resolved.DurationSec,
			)
			if !inMaintenance {
				e.publish(ctx, domain.NotificationEvent{
					Type:       domain.AlertEventRecovery,
					Target:     target,
					Incident:   resolved,
					Message:    fmt.Sprintf("%s (%s) RECOVERED", target.Name, target.URL),
					OccurredAt: result.CheckedAt,
				})
			}
		}

		if result.Status == domain.TargetStatusDegraded && target.CurrentStatus != domain.TargetStatusDegraded && !inMaintenance {
			detail := "high latency detected"
			if result.ErrorMessage != nil && *result.ErrorMessage != "" {
				detail = *result.ErrorMessage
			}
			e.publish(ctx, domain.NotificationEvent{
				Type:       domain.AlertEventDegraded,
				Target:     target,
				Message:    fmt.Sprintf("%s (%s) is DEGRADED: %s", target.Name, target.URL, detail),
				OccurredAt: result.CheckedAt,
			})
		}
	}

	if !inMaintenance {
		e.checkSSLExpiry(ctx, target, result)
	}
	return nil
}

func (e *Evaluator) probeWithRetry(ctx context.Context, target domain.Target) ProbeResult {
	attempts := 1 + target.RetryCount
	if attempts < 1 || target.TargetType == domain.TargetTypeHeartbeat {
		attempts = 1
	}

	retryDelay := time.Duration(target.RetryDelaySec) * time.Second
	if retryDelay <= 0 {
		retryDelay = 5 * time.Second
	}

	var lastResult ProbeResult
	for attempt := 1; attempt <= attempts; attempt++ {
		lastResult = e.prober.Probe(ctx, target)
		if lastResult.Status == domain.TargetStatusUp || lastResult.Status == domain.TargetStatusDegraded {
			return lastResult
		}
		if attempt < attempts {
			if !e.sleepFn(ctx, retryDelay) {
				return lastResult
			}
		}
	}
	return lastResult
}

func (e *Evaluator) checkSSLExpiry(ctx context.Context, target domain.Target, result ProbeResult) {
	if result.TLSExpiresAt == nil {
		return
	}

	now := result.CheckedAt
	remaining := result.TLSExpiresAt.Sub(now)
	threshold := time.Duration(e.sslAlertDays) * 24 * time.Hour
	if remaining > threshold {
		return
	}

	// Avoid spamming: notify at most once every 24 hours per target.
	if target.SSLAlertLastSentAt != nil && now.Sub(*target.SSLAlertLastSentAt) < 24*time.Hour {
		return
	}

	daysLeft := int(remaining.Hours() / 24)
	if err := e.targets.MarkSSLAlertSent(ctx, target.ID, now); err != nil {
		e.logger.Error("mark ssl alert sent failed", "target_id", target.ID, "error", err)
		return
	}

	e.publish(ctx, domain.NotificationEvent{
		Type:       domain.AlertEventSSLExpiring,
		Target:     target,
		Message:    fmt.Sprintf("SSL certificate for %s (%s) expires in %d days (%s)", target.Name, target.URL, daysLeft, result.TLSExpiresAt.Format(time.RFC3339)),
		OccurredAt: now,
	})
}

func (e *Evaluator) publish(ctx context.Context, event domain.NotificationEvent) {
	if e.publisher != nil {
		e.publisher.Publish(ctx, event)
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
