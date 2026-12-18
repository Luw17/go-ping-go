package monitor

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// Scheduler polls due targets and dispatches them to a bounded worker pool.
type Scheduler struct {
	logger        *slog.Logger
	targets       domain.TargetRepository
	checks        domain.CheckRepository
	evaluator     *Evaluator
	workers       int
	pollInterval  time.Duration
	retentionDays int
}

func NewScheduler(
	logger *slog.Logger,
	targets domain.TargetRepository,
	checks domain.CheckRepository,
	evaluator *Evaluator,
	workers int,
	retentionDays int,
) *Scheduler {
	if workers <= 0 {
		workers = 10
	}
	if retentionDays <= 0 {
		retentionDays = 30
	}
	return &Scheduler{
		logger:        logger,
		targets:       targets,
		checks:        checks,
		evaluator:     evaluator,
		workers:       workers,
		pollInterval:  2 * time.Second,
		retentionDays: retentionDays,
	}
}

// Run blocks until ctx is cancelled, cleanly draining in-flight probes.
func (s *Scheduler) Run(ctx context.Context) {
	jobs := make(chan domain.Target, s.workers*2)

	var wg sync.WaitGroup
	for i := 0; i < s.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if err := s.evaluator.Evaluate(ctx, target); err != nil {
					s.logger.Error("evaluate target failed",
						"target_id", target.ID,
						"target", target.Name,
						"error", err,
					)
				}
			}
		}()
	}

	s.logger.Info("uptime scheduler started",
		"workers", s.workers,
		"poll_interval", s.pollInterval.String(),
		"retention_days", s.retentionDays,
	)

	pollTicker := time.NewTicker(s.pollInterval)
	cleanupTicker := time.NewTicker(6 * time.Hour)
	defer pollTicker.Stop()
	defer cleanupTicker.Stop()

	// Run an initial poll immediately on startup.
	s.dispatchDue(ctx, jobs)

	for {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			s.logger.Info("uptime scheduler stopped")
			return
		case <-pollTicker.C:
			s.dispatchDue(ctx, jobs)
		case <-cleanupTicker.C:
			s.cleanupOldChecks(ctx)
		}
	}
}

func (s *Scheduler) dispatchDue(ctx context.Context, jobs chan<- domain.Target) {
	due, err := s.targets.ClaimDueForCheck(ctx, s.workers*2)
	if err != nil {
		if ctx.Err() == nil {
			s.logger.Error("claim due targets failed", "error", err)
		}
		return
	}

	for _, target := range due {
		select {
		case jobs <- target:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Scheduler) cleanupOldChecks(ctx context.Context) {
	cutoff := time.Now().UTC().AddDate(0, 0, -s.retentionDays)
	deleted, err := s.checks.DeleteOlderThan(ctx, cutoff)
	if err != nil {
		s.logger.Error("cleanup old checks failed", "error", err)
		return
	}
	if deleted > 0 {
		s.logger.Info("cleaned up expired checks", "deleted", deleted, "cutoff", cutoff.Format(time.RFC3339))
	}
}
