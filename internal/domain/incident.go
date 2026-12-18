package domain

import "time"

type IncidentStatus string

const (
	IncidentStatusOpen     IncidentStatus = "open"
	IncidentStatusResolved IncidentStatus = "resolved"
)

// Incident tracks a continuous outage window for a target.
type Incident struct {
	ID                 string         `json:"id"`
	TargetID           string         `json:"target_id"`
	TargetName         string         `json:"target_name,omitempty"`
	Status             IncidentStatus `json:"status"`
	Cause              string         `json:"cause"`
	StartedAt          time.Time      `json:"started_at"`
	ResolvedAt         *time.Time     `json:"resolved_at,omitempty"`
	DurationSec        *int           `json:"duration_sec,omitempty"`
	NotifiedDownAt     *time.Time     `json:"notified_down_at,omitempty"`
	NotifiedRecoveryAt *time.Time     `json:"notified_recovery_at,omitempty"`
}
