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
	AlertEventDegraded        AlertEvent = "degraded"
	AlertEventSSLExpiring     AlertEvent = "ssl_expiring"
	AlertEventAuditRegression AlertEvent = "audit_regression"
	AlertEventAuditReport     AlertEvent = "audit_report"
)

// AlertChannel represents a pluggable notification destination.
// If both TargetIDs and Tags are empty, the channel acts globally for all targets.
type AlertChannel struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Type       AlertChannelType `json:"type"`
	Config     json.RawMessage  `json:"config"`
	Events     []AlertEvent     `json:"events"`
	TargetIDs  []string         `json:"target_ids"`
	Tags       []string         `json:"tags"`
	IsActive   bool             `json:"is_active"`
	LastError  *string          `json:"last_error,omitempty"`
	LastSentAt *time.Time       `json:"last_sent_at,omitempty"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// MatchesTarget returns true if the channel is global or explicitly routed to target via ID or tag.
func (c AlertChannel) MatchesTarget(target Target) bool {
	if len(c.TargetIDs) == 0 && len(c.Tags) == 0 {
		return true
	}
	for _, id := range c.TargetIDs {
		if id == target.ID {
			return true
		}
	}
	if len(c.Tags) > 0 && len(target.Tags) > 0 {
		tagSet := make(map[string]struct{}, len(target.Tags))
		for _, t := range target.Tags {
			tagSet[t] = struct{}{}
		}
		for _, ct := range c.Tags {
			if _, ok := tagSet[ct]; ok {
				return true
			}
		}
	}
	return false
}
