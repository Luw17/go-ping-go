package domain

import "time"

type TargetStatus string

const (
	TargetStatusUnknown  TargetStatus = "unknown"
	TargetStatusUp       TargetStatus = "up"
	TargetStatusDown     TargetStatus = "down"
	TargetStatusDegraded TargetStatus = "degraded"
)

type TargetType string

const (
	TargetTypeHTTP      TargetType = "http"
	TargetTypeTCP       TargetType = "tcp"
	TargetTypeDNS       TargetType = "dns"
	TargetTypeHeartbeat TargetType = "heartbeat"
)

// Target represents a monitored website, API, TCP port, DNS record, or heartbeat cron job.
type Target struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	Slug               *string           `json:"slug,omitempty"`
	TargetType         TargetType        `json:"target_type"`
	Method             string            `json:"method"`
	ExpectedStatus     int               `json:"expected_status"`
	Headers            map[string]string `json:"headers"`
	TimeoutMS          int               `json:"timeout_ms"`
	DegradedMS         int               `json:"degraded_ms"`
	Keyword            *string           `json:"keyword,omitempty"`
	KeywordShouldExist bool              `json:"keyword_should_exist"`
	HeartbeatToken     *string           `json:"heartbeat_token,omitempty"`
	Tags               []string          `json:"tags"`
	MaintenanceUntil   *time.Time        `json:"maintenance_until,omitempty"`
	CheckIntervalSec   int               `json:"check_interval_sec"`
	RetryCount         int               `json:"retry_count"`
	RetryDelaySec      int               `json:"retry_delay_sec"`
	AuditEnabled       bool              `json:"audit_enabled"`
	AuditIntervalHours int               `json:"audit_interval_hours"`
	IsActive           bool              `json:"is_active"`
	IsPublic           bool              `json:"is_public"`

	CurrentStatus       TargetStatus `json:"current_status"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	LastCheckedAt       *time.Time   `json:"last_checked_at,omitempty"`
	NextCheckAt         time.Time    `json:"next_check_at"`
	LastAuditedAt       *time.Time   `json:"last_audited_at,omitempty"`
	NextAuditAt         *time.Time   `json:"next_audit_at,omitempty"`
	LastAuditScore      *int16       `json:"last_audit_score,omitempty"`
	SSLExpiresAt        *time.Time   `json:"ssl_expires_at,omitempty"`
	SSLAlertLastSentAt  *time.Time   `json:"ssl_alert_last_sent_at,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// IsInMaintenance reports whether the target is currently inside a maintenance window.
func (t Target) IsInMaintenance(now time.Time) bool {
	if t.MaintenanceUntil == nil {
		return false
	}
	return t.MaintenanceUntil.After(now)
}
