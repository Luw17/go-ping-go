package domain

import (
	"encoding/json"
	"time"
)

type AuditTrigger string

const (
	AuditTriggerScheduled AuditTrigger = "scheduled"
	AuditTriggerManual    AuditTrigger = "manual"
)

type AuditStatus string

const (
	AuditStatusCompleted AuditStatus = "completed"
	AuditStatusFailed    AuditStatus = "failed"
)

// Audit stores a technical, security, and SEO audit snapshot for a target.
type Audit struct {
	ID             string          `json:"id"`
	TargetID       string          `json:"target_id"`
	TriggerType    AuditTrigger    `json:"trigger_type"`
	Status         AuditStatus     `json:"status"`
	HealthScore    *int16          `json:"health_score,omitempty"`
	NetworkScore   *int16          `json:"network_score,omitempty"`
	SecurityScore  *int16          `json:"security_score,omitempty"`
	SEOScore       *int16          `json:"seo_score,omitempty"`
	HasRegressions bool            `json:"has_regressions"`
	Report         json.RawMessage `json:"report"`
	Regressions    json.RawMessage `json:"regressions"`
	ErrorMessage   *string         `json:"error_message,omitempty"`
	DurationMS     *int            `json:"duration_ms,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}
