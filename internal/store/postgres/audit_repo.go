package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type AuditRepo struct {
	pool *pgxpool.Pool
}

func NewAuditRepo(pool *pgxpool.Pool) *AuditRepo {
	return &AuditRepo{pool: pool}
}

func (r *AuditRepo) Create(ctx context.Context, audit domain.Audit) (domain.Audit, error) {
	report := audit.Report
	if len(report) == 0 {
		report = []byte("{}")
	}
	regressions := audit.Regressions
	if len(regressions) == 0 {
		regressions = []byte("[]")
	}

	out, err := scanAudit(r.pool.QueryRow(ctx, `
		INSERT INTO audits (
			target_id, trigger_type, status,
			health_score, network_score, security_score, seo_score,
			has_regressions, report, regressions, error_message, duration_ms
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, target_id, trigger_type, status,
		          health_score, network_score, security_score, seo_score,
		          has_regressions, report, regressions, error_message, duration_ms, created_at
	`,
		audit.TargetID, string(audit.TriggerType), string(audit.Status),
		audit.HealthScore, audit.NetworkScore, audit.SecurityScore, audit.SEOScore,
		audit.HasRegressions, report, regressions, audit.ErrorMessage, audit.DurationMS,
	))
	if err != nil {
		return domain.Audit{}, mapPGError(err)
	}
	return out, nil
}

func (r *AuditRepo) GetByID(ctx context.Context, id string) (domain.Audit, error) {
	out, err := scanAudit(r.pool.QueryRow(ctx, `
		SELECT id, target_id, trigger_type, status,
		       health_score, network_score, security_score, seo_score,
		       has_regressions, report, regressions, error_message, duration_ms, created_at
		FROM audits
		WHERE id = $1
	`, id))
	if err != nil {
		return domain.Audit{}, mapPGError(err)
	}
	return out, nil
}

func (r *AuditRepo) GetLatestCompletedByTarget(ctx context.Context, targetID string) (*domain.Audit, error) {
	out, err := scanAudit(r.pool.QueryRow(ctx, `
		SELECT id, target_id, trigger_type, status,
		       health_score, network_score, security_score, seo_score,
		       has_regressions, report, regressions, error_message, duration_ms, created_at
		FROM audits
		WHERE target_id = $1 AND status = 'completed'
		ORDER BY created_at DESC
		LIMIT 1
	`, targetID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, mapPGError(err)
	}
	return &out, nil
}

func (r *AuditRepo) ListByTarget(ctx context.Context, targetID string, limit int) ([]domain.Audit, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	rows, err := r.pool.Query(ctx, `
		SELECT id, target_id, trigger_type, status,
		       health_score, network_score, security_score, seo_score,
		       has_regressions, report, regressions, error_message, duration_ms, created_at
		FROM audits
		WHERE target_id = $1
		ORDER BY created_at DESC
		LIMIT $2
	`, targetID, limit)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	audits := make([]domain.Audit, 0)
	for rows.Next() {
		a, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		audits = append(audits, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return audits, nil
}

func scanAudit(row rowScanner) (domain.Audit, error) {
	var a domain.Audit
	var triggerType, status string
	err := row.Scan(
		&a.ID, &a.TargetID, &triggerType, &status,
		&a.HealthScore, &a.NetworkScore, &a.SecurityScore, &a.SEOScore,
		&a.HasRegressions, &a.Report, &a.Regressions, &a.ErrorMessage, &a.DurationMS, &a.CreatedAt,
	)
	if err != nil {
		return domain.Audit{}, err
	}
	a.TriggerType = domain.AuditTrigger(triggerType)
	a.Status = domain.AuditStatus(status)
	return a, nil
}
