package postgres

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type CheckRepo struct {
	pool *pgxpool.Pool
}

func NewCheckRepo(pool *pgxpool.Pool) *CheckRepo {
	return &CheckRepo{pool: pool}
}

func (r *CheckRepo) Create(ctx context.Context, check domain.Check) (domain.Check, error) {
	checkedAt := check.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}

	var status string
	err := r.pool.QueryRow(ctx, `
		INSERT INTO checks (
			target_id, status, status_code, ttfb_ms, total_ms,
			tls_expires_at, error_message, checked_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, target_id, status, status_code, ttfb_ms, total_ms,
		          tls_expires_at, error_message, checked_at
	`,
		check.TargetID, string(check.Status), check.StatusCode, check.TTFBMS, check.TotalMS,
		check.TLSExpiresAt, check.ErrorMessage, checkedAt,
	).Scan(
		&check.ID, &check.TargetID, &status, &check.StatusCode, &check.TTFBMS, &check.TotalMS,
		&check.TLSExpiresAt, &check.ErrorMessage, &check.CheckedAt,
	)
	if err != nil {
		return domain.Check{}, mapPGError(err)
	}

	check.Status = domain.TargetStatus(status)
	return check, nil
}

func (r *CheckRepo) ListByTarget(ctx context.Context, targetID string, limit int) ([]domain.Check, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}

	rows, err := r.pool.Query(ctx, `
		SELECT id, target_id, status, status_code, ttfb_ms, total_ms,
		       tls_expires_at, error_message, checked_at
		FROM checks
		WHERE target_id = $1
		ORDER BY checked_at DESC
		LIMIT $2
	`, targetID, limit)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	checks := make([]domain.Check, 0)
	for rows.Next() {
		var c domain.Check
		var status string
		if err := rows.Scan(
			&c.ID, &c.TargetID, &status, &c.StatusCode, &c.TTFBMS, &c.TotalMS,
			&c.TLSExpiresAt, &c.ErrorMessage, &c.CheckedAt,
		); err != nil {
			return nil, err
		}
		c.Status = domain.TargetStatus(status)
		checks = append(checks, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return checks, nil
}

func (r *CheckRepo) SummaryByTarget(ctx context.Context, targetID string, since time.Time, windowHours int) (domain.UptimeSummary, error) {
	summary := domain.UptimeSummary{
		TargetID:    targetID,
		WindowHours: windowHours,
	}

	err := r.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::INT AS total_checks,
			COUNT(*) FILTER (WHERE status = 'up')::INT AS up_checks,
			COUNT(*) FILTER (WHERE status = 'degraded')::INT AS degraded_checks,
			COUNT(*) FILTER (WHERE status = 'down')::INT AS down_checks,
			AVG(ttfb_ms)::FLOAT8 AS avg_ttfb_ms,
			AVG(total_ms)::FLOAT8 AS avg_total_ms,
			MAX(checked_at) AS last_checked_at
		FROM checks
		WHERE target_id = $1
		  AND checked_at >= $2
	`, targetID, since).Scan(
		&summary.TotalChecks,
		&summary.UpChecks,
		&summary.DegradedChecks,
		&summary.DownChecks,
		&summary.AvgTTFBMS,
		&summary.AvgTotalMS,
		&summary.LastCheckedAt,
	)
	if err != nil {
		return domain.UptimeSummary{}, mapPGError(err)
	}

	if summary.TotalChecks > 0 {
		operational := summary.UpChecks + summary.DegradedChecks
		pct := (float64(operational) / float64(summary.TotalChecks)) * 100
		summary.UptimePercent = math.Round(pct*100) / 100
	}

	return summary, nil
}

// DailyHistoryByTarget returns one aggregated point per UTC day over the last `days` days (oldest first).
func (r *CheckRepo) DailyHistoryByTarget(ctx context.Context, targetID string, days int) ([]domain.DailyUptimePoint, error) {
	if days <= 0 || days > 90 {
		days = 30
	}

	nowUTC := time.Now().UTC()
	startDay := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))

	rows, err := r.pool.Query(ctx, `
		SELECT
			TO_CHAR(date_trunc('day', checked_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day_str,
			COUNT(*)::INT AS total_checks,
			COUNT(*) FILTER (WHERE status = 'up')::INT AS up_checks,
			COUNT(*) FILTER (WHERE status = 'degraded')::INT AS degraded_checks,
			COUNT(*) FILTER (WHERE status = 'down')::INT AS down_checks,
			AVG(total_ms)::FLOAT8 AS avg_total_ms
		FROM checks
		WHERE target_id = $1
		  AND checked_at >= $2
		GROUP BY 1
		ORDER BY 1 ASC
	`, targetID, startDay)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	byDay := make(map[string]domain.DailyUptimePoint, days)
	for rows.Next() {
		var pt domain.DailyUptimePoint
		if err := rows.Scan(
			&pt.Date,
			&pt.TotalChecks,
			&pt.UpChecks,
			&pt.DegradedChecks,
			&pt.DownChecks,
			&pt.AvgTotalMS,
		); err != nil {
			return nil, err
		}
		if pt.TotalChecks > 0 {
			pct := math.Round((float64(pt.UpChecks+pt.DegradedChecks)/float64(pt.TotalChecks))*10000) / 100
			pt.UptimePercent = &pct
		}
		byDay[pt.Date] = pt
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	points := make([]domain.DailyUptimePoint, 0, days)
	for i := 0; i < days; i++ {
		d := startDay.AddDate(0, 0, i).Format("2006-01-02")
		if pt, ok := byDay[d]; ok {
			points = append(points, pt)
		} else {
			points = append(points, domain.DailyUptimePoint{Date: d})
		}
	}
	return points, nil
}

func (r *CheckRepo) DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM checks WHERE checked_at < $1`, cutoff)
	if err != nil {
		return 0, mapPGError(err)
	}
	return tag.RowsAffected(), nil
}
