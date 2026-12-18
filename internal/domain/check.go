package domain

import "time"

// Check represents a single uptime probe result.
type Check struct {
	ID           int64        `json:"id"`
	TargetID     string       `json:"target_id"`
	Status       TargetStatus `json:"status"`
	StatusCode   *int         `json:"status_code,omitempty"`
	TTFBMS       *int         `json:"ttfb_ms,omitempty"`
	TotalMS      *int         `json:"total_ms,omitempty"`
	TLSExpiresAt *time.Time   `json:"tls_expires_at,omitempty"`
	ErrorMessage *string      `json:"error_message,omitempty"`
	CheckedAt    time.Time    `json:"checked_at"`
}
