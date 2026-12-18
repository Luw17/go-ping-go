package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type IncidentRepo struct {
	pool *pgxpool.Pool
}

func NewIncidentRepo(pool *pgxpool.Pool) *IncidentRepo {
	return &IncidentRepo{pool: pool}
}

// Open opens a new incident for targetID if none is currently open.
// Returns (incident, created=true, nil) when a new incident was created,
// or (existing, created=false, nil) if an open incident already existed.
func (r *IncidentRepo) Open(ctx context.Context, targetID, cause string, startedAt time.Time) (domain.Incident, bool, error) {
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}

	inc, err := scanIncident(r.pool.QueryRow(ctx, `
		INSERT INTO incidents (target_id, status, cause, started_at)
		VALUES ($1, 'open', $2, $3)
		ON CONFLICT (target_id) WHERE status = 'open' DO NOTHING
		RETURNING id, target_id, '', status, cause, started_at, resolved_at,
		          duration_sec, notified_down_at, notified_recovery_at
	`, targetID, cause, startedAt))
	if err == nil {
		return inc, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return domain.Incident{}, false, mapPGError(err)
	}

	// An open incident already exists; return it with created=false.
	existing, err := scanIncident(r.pool.QueryRow(ctx, `
		SELECT i.id, i.target_id, COALESCE(t.name, ''), i.status, i.cause, i.started_at, i.resolved_at,
		       i.duration_sec, i.notified_down_at, i.notified_recovery_at
		FROM incidents i
		LEFT JOIN targets t ON t.id = i.target_id
		WHERE i.target_id = $1 AND i.status = 'open'
		LIMIT 1
	`, targetID))
	if err != nil {
		return domain.Incident{}, false, mapPGError(err)
	}
	return existing, false, nil
}

// ResolveOpen resolves any open incident for targetID and returns it, or nil if none was open.
func (r *IncidentRepo) ResolveOpen(ctx context.Context, targetID string, resolvedAt time.Time) (*domain.Incident, error) {
	if resolvedAt.IsZero() {
		resolvedAt = time.Now().UTC()
	}

	inc, err := scanIncident(r.pool.QueryRow(ctx, `
		UPDATE incidents
		SET
			status = 'resolved',
			resolved_at = $2,
			duration_sec = GREATEST(EXTRACT(EPOCH FROM ($2 - started_at))::INT, 0)
		WHERE target_id = $1 AND status = 'open'
		RETURNING id, target_id, '', status, cause, started_at, resolved_at,
		          duration_sec, notified_down_at, notified_recovery_at
	`, targetID, resolvedAt))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, mapPGError(err)
	}
	return &inc, nil
}

func (r *IncidentRepo) ListByTarget(ctx context.Context, targetID string, limit int) ([]domain.Incident, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	rows, err := r.pool.Query(ctx, `
		SELECT i.id, i.target_id, COALESCE(t.name, ''), i.status, i.cause, i.started_at, i.resolved_at,
		       i.duration_sec, i.notified_down_at, i.notified_recovery_at
		FROM incidents i
		LEFT JOIN targets t ON t.id = i.target_id
		WHERE i.target_id = $1
		ORDER BY i.started_at DESC
		LIMIT $2
	`, targetID, limit)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	return collectIncidents(rows)
}

func (r *IncidentRepo) ListRecent(ctx context.Context, limit int) ([]domain.Incident, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	rows, err := r.pool.Query(ctx, `
		SELECT i.id, i.target_id, COALESCE(t.name, ''), i.status, i.cause, i.started_at, i.resolved_at,
		       i.duration_sec, i.notified_down_at, i.notified_recovery_at
		FROM incidents i
		LEFT JOIN targets t ON t.id = i.target_id
		ORDER BY i.started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	return collectIncidents(rows)
}

func (r *IncidentRepo) ListRecentPublic(ctx context.Context, limit int) ([]domain.Incident, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}

	rows, err := r.pool.Query(ctx, `
		SELECT i.id, i.target_id, COALESCE(t.name, ''), i.status, i.cause, i.started_at, i.resolved_at,
		       i.duration_sec, i.notified_down_at, i.notified_recovery_at
		FROM incidents i
		INNER JOIN targets t ON t.id = i.target_id
		WHERE t.is_active = TRUE AND t.is_public = TRUE
		ORDER BY i.started_at DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	return collectIncidents(rows)
}

func scanIncident(row rowScanner) (domain.Incident, error) {
	var inc domain.Incident
	var status string
	err := row.Scan(
		&inc.ID, &inc.TargetID, &inc.TargetName, &status, &inc.Cause, &inc.StartedAt, &inc.ResolvedAt,
		&inc.DurationSec, &inc.NotifiedDownAt, &inc.NotifiedRecoveryAt,
	)
	if err != nil {
		return domain.Incident{}, err
	}
	inc.Status = domain.IncidentStatus(status)
	return inc, nil
}

func collectIncidents(rows pgx.Rows) ([]domain.Incident, error) {
	incidents := make([]domain.Incident, 0)
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		incidents = append(incidents, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return incidents, nil
}
