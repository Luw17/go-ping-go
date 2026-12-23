package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Luw17/go-ping-go/internal/domain"
)

const targetColumns = `
	id, name, url, slug, target_type, method, expected_status, headers,
	timeout_ms, degraded_ms, keyword, keyword_should_exist, heartbeat_token,
	tags, maintenance_until, check_interval_sec, retry_count, retry_delay_sec,
	audit_enabled, audit_interval_hours, is_active, is_public,
	current_status, consecutive_failures, last_checked_at, next_check_at,
	last_audited_at, next_audit_at, last_audit_score, ssl_expires_at,
	ssl_alert_last_sent_at, created_at, updated_at
`

type TargetRepo struct {
	pool *pgxpool.Pool
}

func NewTargetRepo(pool *pgxpool.Pool) *TargetRepo {
	return &TargetRepo{pool: pool}
}

func (r *TargetRepo) Create(ctx context.Context, in domain.CreateTargetInput) (domain.Target, error) {
	headersJSON, err := marshalHeaders(in.Headers)
	if err != nil {
		return domain.Target{}, err
	}

	targetType := in.TargetType
	if targetType == "" {
		targetType = domain.TargetTypeHTTP
	}

	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}

	var nextAuditAt *time.Time
	if in.AuditEnabled && targetType == domain.TargetTypeHTTP {
		now := time.Now().UTC()
		nextAuditAt = &now
	}

	nextCheckAt := time.Now().UTC()
	if targetType == domain.TargetTypeHeartbeat {
		interval := in.CheckIntervalSec
		if interval < 10 {
			interval = 60
		}
		nextCheckAt = nextCheckAt.Add(time.Duration(interval) * time.Second)
	}

	query := `
		INSERT INTO targets (
			name, url, slug, target_type, method, expected_status, headers,
			timeout_ms, degraded_ms, keyword, keyword_should_exist, heartbeat_token,
			tags, maintenance_until, check_interval_sec, retry_count, retry_delay_sec,
			audit_enabled, audit_interval_hours, is_active, is_public,
			next_check_at, next_audit_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12,
			$13, $14, $15, $16, $17,
			$18, $19, $20, $21,
			$22, $23
		)
		RETURNING ` + targetColumns

	t, err := scanTarget(r.pool.QueryRow(ctx, query,
		in.Name, in.URL, in.Slug, string(targetType), in.Method, in.ExpectedStatus, headersJSON,
		in.TimeoutMS, in.DegradedMS, in.Keyword, in.KeywordShouldExist, in.HeartbeatToken,
		tags, in.MaintenanceUntil, in.CheckIntervalSec, in.RetryCount, in.RetryDelaySec,
		in.AuditEnabled, in.AuditIntervalHours, in.IsActive, in.IsPublic,
		nextCheckAt, nextAuditAt,
	))
	if err != nil {
		return domain.Target{}, mapPGError(err)
	}
	return t, nil
}

func (r *TargetRepo) GetByID(ctx context.Context, id string) (domain.Target, error) {
	query := `SELECT ` + targetColumns + ` FROM targets WHERE id = $1`
	t, err := scanTarget(r.pool.QueryRow(ctx, query, id))
	if err != nil {
		return domain.Target{}, mapPGError(err)
	}
	return t, nil
}

func (r *TargetRepo) GetBySlug(ctx context.Context, slug string) (domain.Target, error) {
	query := `SELECT ` + targetColumns + ` FROM targets WHERE slug = $1`
	t, err := scanTarget(r.pool.QueryRow(ctx, query, slug))
	if err != nil {
		return domain.Target{}, mapPGError(err)
	}
	return t, nil
}

func (r *TargetRepo) GetByHeartbeatToken(ctx context.Context, token string) (domain.Target, error) {
	query := `SELECT ` + targetColumns + ` FROM targets WHERE heartbeat_token = $1`
	t, err := scanTarget(r.pool.QueryRow(ctx, query, token))
	if err != nil {
		return domain.Target{}, mapPGError(err)
	}
	return t, nil
}

func (r *TargetRepo) List(ctx context.Context) ([]domain.Target, error) {
	query := `SELECT ` + targetColumns + ` FROM targets ORDER BY created_at DESC`
	return r.queryTargets(ctx, query)
}

func (r *TargetRepo) ListPublic(ctx context.Context) ([]domain.Target, error) {
	query := `SELECT ` + targetColumns + ` FROM targets WHERE is_active = TRUE AND is_public = TRUE ORDER BY name ASC`
	return r.queryTargets(ctx, query)
}

func (r *TargetRepo) Update(ctx context.Context, id string, in domain.UpdateTargetInput) (domain.Target, error) {
	headersJSON, err := marshalHeaders(in.Headers)
	if err != nil {
		return domain.Target{}, err
	}

	targetType := in.TargetType
	if targetType == "" {
		targetType = domain.TargetTypeHTTP
	}

	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}

	query := `
		UPDATE targets
		SET
			name = $2,
			url = $3,
			slug = $4,
			target_type = $5,
			method = $6,
			expected_status = $7,
			headers = $8,
			timeout_ms = $9,
			degraded_ms = $10,
			keyword = $11,
			keyword_should_exist = $12,
			heartbeat_token = COALESCE($13, heartbeat_token),
			tags = $14,
			maintenance_until = $15,
			check_interval_sec = $16,
			retry_count = $17,
			retry_delay_sec = $18,
			audit_enabled = $19,
			audit_interval_hours = $20,
			is_active = $21,
			is_public = $22,
			updated_at = NOW()
		WHERE id = $1
		RETURNING ` + targetColumns

	t, err := scanTarget(r.pool.QueryRow(ctx, query,
		id, in.Name, in.URL, in.Slug, string(targetType), in.Method, in.ExpectedStatus, headersJSON,
		in.TimeoutMS, in.DegradedMS, in.Keyword, in.KeywordShouldExist, in.HeartbeatToken,
		tags, in.MaintenanceUntil, in.CheckIntervalSec, in.RetryCount, in.RetryDelaySec,
		in.AuditEnabled, in.AuditIntervalHours, in.IsActive, in.IsPublic,
	))
	if err != nil {
		return domain.Target{}, mapPGError(err)
	}
	return t, nil
}

func (r *TargetRepo) Delete(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM targets WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *TargetRepo) ClaimDueForCheck(ctx context.Context, limit int) ([]domain.Target, error) {
	if limit <= 0 {
		limit = 20
	}

	query := `
		WITH due AS (
			SELECT id
			FROM targets
			WHERE is_active = TRUE
			  AND next_check_at <= NOW()
			ORDER BY next_check_at ASC
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE targets t
		SET next_check_at = NOW() + make_interval(secs => GREATEST(t.check_interval_sec, 10))
		FROM due
		WHERE t.id = due.id
		RETURNING ` + targetColumnsAliased("t")

	return r.queryTargets(ctx, query, limit)
}

func (r *TargetRepo) UpdateCheckState(ctx context.Context, state domain.TargetCheckStateUpdate) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE targets
		SET
			current_status = $2,
			consecutive_failures = $3,
			last_checked_at = COALESCE($4, last_checked_at),
			next_check_at = $5,
			ssl_expires_at = COALESCE($6, ssl_expires_at),
			updated_at = NOW()
		WHERE id = $1
	`, state.TargetID, string(state.Status), state.ConsecutiveFailures, state.LastCheckedAt, state.NextCheckAt, state.SSLExpiresAt)
	return mapPGError(err)
}

func (r *TargetRepo) MarkSSLAlertSent(ctx context.Context, targetID string, sentAt time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE targets
		SET ssl_alert_last_sent_at = $2, updated_at = NOW()
		WHERE id = $1
	`, targetID, sentAt)
	return mapPGError(err)
}

func (r *TargetRepo) ClaimDueForAudit(ctx context.Context, limit int) ([]domain.Target, error) {
	if limit <= 0 {
		limit = 5
	}

	query := `
		WITH due AS (
			SELECT id
			FROM targets
			WHERE is_active = TRUE
			  AND audit_enabled = TRUE
			  AND target_type = 'http'
			  AND (next_audit_at IS NULL OR next_audit_at <= NOW())
			ORDER BY COALESCE(next_audit_at, '1970-01-01'::timestamptz) ASC
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE targets t
		SET next_audit_at = NOW() + make_interval(hours => GREATEST(t.audit_interval_hours, 1))
		FROM due
		WHERE t.id = due.id
		RETURNING ` + targetColumnsAliased("t")

	return r.queryTargets(ctx, query, limit)
}

func (r *TargetRepo) UpdateAuditState(ctx context.Context, targetID string, score *int16, auditedAt, nextAuditAt time.Time) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE targets
		SET
			last_audit_score = COALESCE($2, last_audit_score),
			last_audited_at = $3,
			next_audit_at = $4,
			updated_at = NOW()
		WHERE id = $1
	`, targetID, score, auditedAt, nextAuditAt)
	return mapPGError(err)
}

func (r *TargetRepo) queryTargets(ctx context.Context, query string, args ...any) ([]domain.Target, error) {
	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	targets := make([]domain.Target, 0)
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTarget(row rowScanner) (domain.Target, error) {
	var t domain.Target
	var headersRaw []byte
	var status string
	var targetType string
	var tags []string

	err := row.Scan(
		&t.ID, &t.Name, &t.URL, &t.Slug, &targetType, &t.Method, &t.ExpectedStatus, &headersRaw,
		&t.TimeoutMS, &t.DegradedMS, &t.Keyword, &t.KeywordShouldExist, &t.HeartbeatToken,
		&tags, &t.MaintenanceUntil, &t.CheckIntervalSec, &t.RetryCount, &t.RetryDelaySec,
		&t.AuditEnabled, &t.AuditIntervalHours, &t.IsActive, &t.IsPublic,
		&status, &t.ConsecutiveFailures, &t.LastCheckedAt, &t.NextCheckAt,
		&t.LastAuditedAt, &t.NextAuditAt, &t.LastAuditScore, &t.SSLExpiresAt,
		&t.SSLAlertLastSentAt, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return domain.Target{}, err
	}

	t.CurrentStatus = domain.TargetStatus(status)
	t.TargetType = domain.TargetType(targetType)
	if t.TargetType == "" {
		t.TargetType = domain.TargetTypeHTTP
	}
	if tags == nil {
		tags = []string{}
	}
	t.Tags = tags
	t.Headers = map[string]string{}
	if len(headersRaw) > 0 {
		if err := json.Unmarshal(headersRaw, &t.Headers); err != nil {
			return domain.Target{}, fmt.Errorf("unmarshal target headers: %w", err)
		}
	}
	return t, nil
}

func targetColumnsAliased(alias string) string {
	return fmt.Sprintf(`
		%s.id, %s.name, %s.url, %s.slug, %s.target_type, %s.method, %s.expected_status, %s.headers,
		%s.timeout_ms, %s.degraded_ms, %s.keyword, %s.keyword_should_exist, %s.heartbeat_token,
		%s.tags, %s.maintenance_until, %s.check_interval_sec, %s.retry_count, %s.retry_delay_sec,
		%s.audit_enabled, %s.audit_interval_hours, %s.is_active, %s.is_public,
		%s.current_status, %s.consecutive_failures, %s.last_checked_at, %s.next_check_at,
		%s.last_audited_at, %s.next_audit_at, %s.last_audit_score, %s.ssl_expires_at,
		%s.ssl_alert_last_sent_at, %s.created_at, %s.updated_at
	`,
		alias, alias, alias, alias, alias, alias, alias, alias,
		alias, alias, alias, alias, alias,
		alias, alias, alias, alias, alias,
		alias, alias, alias, alias,
		alias, alias, alias, alias,
		alias, alias, alias, alias,
		alias, alias, alias,
	)
}

func marshalHeaders(headers map[string]string) ([]byte, error) {
	if headers == nil {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("marshal headers: %w", err)
	}
	return b, nil
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return domain.ErrConflict
		case "22P02": // invalid_text_representation (e.g., invalid UUID)
			return domain.ErrNotFound
		}
	}
	return err
}
