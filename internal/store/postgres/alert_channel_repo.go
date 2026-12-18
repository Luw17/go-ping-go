package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Luw17/go-ping-go/internal/domain"
)

const alertChannelColumns = `
	id, name, type, config, events, target_ids, tags, is_active, last_error, last_sent_at, created_at, updated_at
`

type AlertChannelRepo struct {
	pool *pgxpool.Pool
}

func NewAlertChannelRepo(pool *pgxpool.Pool) *AlertChannelRepo {
	return &AlertChannelRepo{pool: pool}
}

func (r *AlertChannelRepo) Create(ctx context.Context, in domain.AlertChannelInput) (domain.AlertChannel, error) {
	cfg := in.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	events := alertEventsToStrings(in.Events)
	targetIDs := in.TargetIDs
	if targetIDs == nil {
		targetIDs = []string{}
	}
	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}

	ch, err := scanAlertChannel(r.pool.QueryRow(ctx, `
		INSERT INTO alert_channels (name, type, config, events, target_ids, tags, is_active)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING `+alertChannelColumns,
		in.Name, string(in.Type), cfg, events, targetIDs, tags, in.IsActive,
	))
	if err != nil {
		return domain.AlertChannel{}, mapPGError(err)
	}
	return ch, nil
}

func (r *AlertChannelRepo) GetByID(ctx context.Context, id string) (domain.AlertChannel, error) {
	ch, err := scanAlertChannel(r.pool.QueryRow(ctx, `
		SELECT `+alertChannelColumns+`
		FROM alert_channels
		WHERE id = $1
	`, id))
	if err != nil {
		return domain.AlertChannel{}, mapPGError(err)
	}
	return ch, nil
}

func (r *AlertChannelRepo) List(ctx context.Context) ([]domain.AlertChannel, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+alertChannelColumns+`
		FROM alert_channels
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	channels := make([]domain.AlertChannel, 0)
	for rows.Next() {
		ch, err := scanAlertChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return channels, nil
}

func (r *AlertChannelRepo) ListActiveForEvent(ctx context.Context, event domain.AlertEvent) ([]domain.AlertChannel, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+alertChannelColumns+`
		FROM alert_channels
		WHERE is_active = TRUE
		  AND $1 = ANY(events)
	`, string(event))
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	channels := make([]domain.AlertChannel, 0)
	for rows.Next() {
		ch, err := scanAlertChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return channels, nil
}

func (r *AlertChannelRepo) Update(ctx context.Context, id string, in domain.AlertChannelInput) (domain.AlertChannel, error) {
	cfg := in.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	events := alertEventsToStrings(in.Events)
	targetIDs := in.TargetIDs
	if targetIDs == nil {
		targetIDs = []string{}
	}
	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}

	ch, err := scanAlertChannel(r.pool.QueryRow(ctx, `
		UPDATE alert_channels
		SET
			name = $2,
			type = $3,
			config = $4,
			events = $5,
			target_ids = $6,
			tags = $7,
			is_active = $8,
			updated_at = NOW()
		WHERE id = $1
		RETURNING `+alertChannelColumns,
		id, in.Name, string(in.Type), cfg, events, targetIDs, tags, in.IsActive,
	))
	if err != nil {
		return domain.AlertChannel{}, mapPGError(err)
	}
	return ch, nil
}

func (r *AlertChannelRepo) Delete(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1`, id)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *AlertChannelRepo) RecordDelivery(ctx context.Context, id string, sentAt time.Time, errMsg *string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE alert_channels
		SET last_sent_at = $2, last_error = $3, updated_at = NOW()
		WHERE id = $1
	`, id, sentAt, errMsg)
	return mapPGError(err)
}

func scanAlertChannel(row rowScanner) (domain.AlertChannel, error) {
	var ch domain.AlertChannel
	var chType string
	var events []string
	var targetIDs []string
	var tags []string
	err := row.Scan(
		&ch.ID, &ch.Name, &chType, &ch.Config, &events, &targetIDs, &tags, &ch.IsActive,
		&ch.LastError, &ch.LastSentAt, &ch.CreatedAt, &ch.UpdatedAt,
	)
	if err != nil {
		return domain.AlertChannel{}, err
	}
	ch.Type = domain.AlertChannelType(chType)
	ch.Events = make([]domain.AlertEvent, 0, len(events))
	for _, ev := range events {
		ch.Events = append(ch.Events, domain.AlertEvent(ev))
	}
	if targetIDs == nil {
		targetIDs = []string{}
	}
	if tags == nil {
		tags = []string{}
	}
	ch.TargetIDs = targetIDs
	ch.Tags = tags
	return ch, nil
}

func alertEventsToStrings(events []domain.AlertEvent) []string {
	if len(events) == 0 {
		return []string{"down", "recovery", "ssl_expiring", "audit_regression"}
	}
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, string(ev))
	}
	return out
}
