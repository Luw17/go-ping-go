package domain

import (
	"encoding/json"
	"time"
)

type AlertChannelType string

const (
	AlertChannelDiscord  AlertChannelType = "discord"
	AlertChannelTelegram AlertChannelType = "telegram"
	AlertChannelWebhook  AlertChannelType = "webhook"
	AlertChannelEmail    AlertChannelType = "email"
)

type AlertEvent string

const (
	AlertEventDown            AlertEvent = "down"
	AlertEventRecovery        AlertEvent = "recovery"
	AlertEventSSLExpiring     AlertEvent = "ssl_expiring"
	AlertEventAuditRegression AlertEvent = "audit_regression"
	AlertEventAuditReport     AlertEvent = "audit_report"
)

// AlertChannel represents a pluggable notification destination.
type AlertChannel struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Type       AlertChannelType `json:"type"`
	Config     json.RawMessage  `json:"config"`
	Events     []AlertEvent     `json:"events"`
	IsActive   bool             `json:"is_active"`
	LastError  *string          `json:"last_error,omitempty"`
	LastSentAt *time.Time       `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}
