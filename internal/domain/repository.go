package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound     = errors.New("resource not found")
	ErrConflict     = errors.New("resource conflict")
	ErrInvalidInput = errors.New("invalid input")
)

// CreateTargetInput holds fields required to create a new monitored target.
type CreateTargetInput struct {
	Name               string
	URL                string
	Slug               *string
	TargetType         TargetType
	Method             string
	ExpectedStatus     int
	Headers            map[string]string
	TimeoutMS          int
	DegradedMS         int
	Keyword            *string
	KeywordShouldExist bool
	HeartbeatToken     *string
	Tags               []string
	MaintenanceUntil   *time.Time
	CheckIntervalSec   int
	RetryCount         int
	RetryDelaySec      int
	AuditEnabled       bool
	AuditIntervalHours int
	IsActive           bool
	IsPublic           bool
}

// UpdateTargetInput holds mutable fields for updating a target.
type UpdateTargetInput struct {
	Name               string
	URL                string
	Slug               *string
	TargetType         TargetType
	Method             string
	ExpectedStatus     int
	Headers            map[string]string
	TimeoutMS          int
	DegradedMS         int
	Keyword            *string
	KeywordShouldExist bool
	HeartbeatToken     *string
	Tags               []string
	MaintenanceUntil   *time.Time
	CheckIntervalSec   int
	RetryCount         int
	RetryDelaySec      int
	AuditEnabled       bool
	AuditIntervalHours int
	IsActive           bool
	IsPublic           bool
}

// TargetCheckStateUpdate updates the operational cache fields on a target after a check.
type TargetCheckStateUpdate struct {
	TargetID            string
	Status              TargetStatus
	ConsecutiveFailures int
	LastCheckedAt       *time.Time
	NextCheckAt         time.Time
	SSLExpiresAt        *time.Time
}

// UptimeSummary summarizes availability and latency for a target over a time window.
type UptimeSummary struct {
	TargetID       string     `json:"target_id"`
	WindowHours    int        `json:"window_hours"`
	TotalChecks    int        `json:"total_checks"`
	UpChecks       int        `json:"up_checks"`
	DegradedChecks int        `json:"degraded_checks"`
	DownChecks     int        `json:"down_checks"`
	UptimePercent  float64    `json:"uptime_percent"`
	AvgTTFBMS      *float64   `json:"avg_ttfb_ms,omitempty"`
	AvgTotalMS     *float64   `json:"avg_total_ms,omitempty"`
	LastCheckedAt  *time.Time `json:"last_checked_at,omitempty"`
}

// TargetRepository manages monitored targets.
type TargetRepository interface {
	Create(ctx context.Context, in CreateTargetInput) (Target, error)
	GetByID(ctx context.Context, id string) (Target, error)
	GetBySlug(ctx context.Context, slug string) (Target, error)
	GetByHeartbeatToken(ctx context.Context, token string) (Target, error)
	List(ctx context.Context) ([]Target, error)
	ListPublic(ctx context.Context) ([]Target, error)
	Update(ctx context.Context, id string, in UpdateTargetInput) (Target, error)
	Delete(ctx context.Context, id string) error

	// ClaimDueForCheck atomically fetches active targets due for checking
	// and bumps their next_check_at so concurrent workers don't double-probe.
	ClaimDueForCheck(ctx context.Context, limit int) ([]Target, error)
	UpdateCheckState(ctx context.Context, state TargetCheckStateUpdate) error
	MarkSSLAlertSent(ctx context.Context, targetID string, sentAt time.Time) error

	// ClaimDueForAudit atomically fetches active targets due for scheduled audits.
	ClaimDueForAudit(ctx context.Context, limit int) ([]Target, error)
	UpdateAuditState(ctx context.Context, targetID string, score *int16, auditedAt, nextAuditAt time.Time) error
}

// AuditRepository persists and retrieves technical/security/SEO audits.
type AuditRepository interface {
	Create(ctx context.Context, audit Audit) (Audit, error)
	GetByID(ctx context.Context, id string) (Audit, error)
	GetLatestCompletedByTarget(ctx context.Context, targetID string) (*Audit, error)
	ListByTarget(ctx context.Context, targetID string, limit int) ([]Audit, error)
}

// CheckRepository stores and queries uptime check history.
type CheckRepository interface {
	Create(ctx context.Context, check Check) (Check, error)
	ListByTarget(ctx context.Context, targetID string, limit int) ([]Check, error)
	SummaryByTarget(ctx context.Context, targetID string, since time.Time, windowHours int) (UptimeSummary, error)
	DailyHistoryByTarget(ctx context.Context, targetID string, days int) ([]DailyUptimePoint, error)
	DeleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error)
}

// IncidentRepository manages outage windows.
type IncidentRepository interface {
	Open(ctx context.Context, targetID, cause string, startedAt time.Time) (Incident, bool, error)
	ResolveOpen(ctx context.Context, targetID string, resolvedAt time.Time) (*Incident, error)
	ListByTarget(ctx context.Context, targetID string, limit int) ([]Incident, error)
	ListRecent(ctx context.Context, limit int) ([]Incident, error)
	ListRecentPublic(ctx context.Context, limit int) ([]Incident, error)
}

// NotificationAttachment carries an optional binary file (e.g., PDF audit report).
type NotificationAttachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// NotificationEvent is emitted by core engines (monitor, auditor) on state transitions
// or triggered manually by the user (e.g., sending an audit report).
type NotificationEvent struct {
	Type       AlertEvent
	Target     Target
	Incident   *Incident
	Message    string
	Attachment *NotificationAttachment
	OccurredAt time.Time
}

// EventPublisher decouples core engines from the concrete notifier implementation.
type EventPublisher interface {
	Publish(ctx context.Context, event NotificationEvent)
}

// AlertChannelInput holds mutable fields for creating or updating an alert channel.
type AlertChannelInput struct {
	Name      string
	Type      AlertChannelType
	Config    []byte
	Events    []AlertEvent
	TargetIDs []string
	Tags      []string
	IsActive  bool
}

// AlertChannelRepository manages pluggable alert channels.
type AlertChannelRepository interface {
	Create(ctx context.Context, in AlertChannelInput) (AlertChannel, error)
	GetByID(ctx context.Context, id string) (AlertChannel, error)
	List(ctx context.Context) ([]AlertChannel, error)
	ListActiveForEvent(ctx context.Context, event AlertEvent) ([]AlertChannel, error)
	Update(ctx context.Context, id string, in AlertChannelInput) (AlertChannel, error)
	Delete(ctx context.Context, id string) error
	RecordDelivery(ctx context.Context, id string, sentAt time.Time, errMsg *string) error
}
