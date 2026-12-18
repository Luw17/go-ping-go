package api

import (
	"net/http"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type publicTargetStatus struct {
	Name           string              `json:"name"`
	Slug           *string             `json:"slug,omitempty"`
	Status         domain.TargetStatus `json:"status"`
	LastCheckedAt  *time.Time          `json:"last_checked_at,omitempty"`
	LastAuditScore *int16              `json:"last_audit_score,omitempty"`
	SSLExpiresAt   *time.Time          `json:"ssl_expires_at,omitempty"`
}

func (s *Server) handlePublicStatus(w http.ResponseWriter, r *http.Request) {
	targets, err := s.targets.ListPublic(r.Context())
	if err != nil {
		s.logger.Error("list public targets failed", "error", err)
		writeDomainError(w, err)
		return
	}

	overall := "operational"
	items := make([]publicTargetStatus, 0, len(targets))
	for _, t := range targets {
		if t.CurrentStatus == domain.TargetStatusDown {
			overall = "outage"
		} else if t.CurrentStatus == domain.TargetStatusDegraded && overall == "operational" {
			overall = "degraded"
		}
		items = append(items, publicTargetStatus{
			Name:           t.Name,
			Slug:           t.Slug,
			Status:         t.CurrentStatus,
			LastCheckedAt:  t.LastCheckedAt,
			LastAuditScore: t.LastAuditScore,
			SSLExpiresAt:   t.SSLExpiresAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     overall,
		"updated_at": time.Now().UTC(),
		"services":   items,
	})
}
