package api

import (
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type publicTargetStatus struct {
	Name             string                    `json:"name"`
	Slug             *string                   `json:"slug,omitempty"`
	TargetType       domain.TargetType         `json:"target_type"`
	Status           domain.TargetStatus       `json:"status"`
	InMaintenance    bool                      `json:"in_maintenance"`
	MaintenanceUntil *time.Time                `json:"maintenance_until,omitempty"`
	LastCheckedAt    *time.Time                `json:"last_checked_at,omitempty"`
	LastAuditScore   *int16                    `json:"last_audit_score,omitempty"`
	SSLExpiresAt     *time.Time                `json:"ssl_expires_at,omitempty"`
	Uptime30d        *float64                  `json:"uptime_30d,omitempty"`
	DailyUptime      []domain.DailyUptimePoint `json:"daily_uptime,omitempty"`
}

func (s *Server) handlePublicStatus(w http.ResponseWriter, r *http.Request) {
	targets, err := s.targets.ListPublic(r.Context())
	if err != nil {
		s.logger.Error("list public targets failed", "error", err)
		writeDomainError(w, err)
		return
	}

	now := time.Now().UTC()
	overall, items := s.buildPublicItems(r, targets, now)

	var incidents []domain.Incident
	if s.incidents != nil {
		if list, err := s.incidents.ListRecentPublic(r.Context(), 10); err == nil {
			incidents = list
		}
	}
	if incidents == nil {
		incidents = []domain.Incident{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     overall,
		"updated_at": now,
		"services":   items,
		"incidents":  incidents,
	})
}

func (s *Server) handlePublicStatusBySlug(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeError(w, http.StatusBadRequest, "missing slug")
		return
	}

	target, err := s.targets.GetBySlug(r.Context(), slug)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if !target.IsActive || !target.IsPublic {
		writeError(w, http.StatusNotFound, "status page not found")
		return
	}

	now := time.Now().UTC()
	overall, items := s.buildPublicItems(r, []domain.Target{target}, now)

	var incidents []domain.Incident
	if s.incidents != nil {
		if list, err := s.incidents.ListByTarget(r.Context(), target.ID, 10); err == nil {
			incidents = list
		}
	}
	if incidents == nil {
		incidents = []domain.Incident{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     overall,
		"updated_at": now,
		"slug":       slug,
		"services":   items,
		"incidents":  incidents,
	})
}

func (s *Server) buildPublicItems(r *http.Request, targets []domain.Target, now time.Time) (string, []publicTargetStatus) {
	overall := "operational"
	items := make([]publicTargetStatus, 0, len(targets))
	since30d := now.Add(-30 * 24 * time.Hour)

	for _, t := range targets {
		inMaint := t.IsInMaintenance(now)
		if !inMaint {
			if t.CurrentStatus == domain.TargetStatusDown {
				overall = "outage"
			} else if t.CurrentStatus == domain.TargetStatusDegraded && overall == "operational" {
				overall = "degraded"
			}
		}

		item := publicTargetStatus{
			Name:             t.Name,
			Slug:             t.Slug,
			TargetType:       t.TargetType,
			Status:           t.CurrentStatus,
			InMaintenance:    inMaint,
			MaintenanceUntil: t.MaintenanceUntil,
			LastCheckedAt:    t.LastCheckedAt,
			LastAuditScore:   t.LastAuditScore,
			SSLExpiresAt:     t.SSLExpiresAt,
		}

		if s.checks != nil {
			if summary, err := s.checks.SummaryByTarget(r.Context(), t.ID, since30d, 24*30); err == nil && summary.TotalChecks > 0 {
				pct := summary.UptimePercent
				item.Uptime30d = &pct
			}
			if daily, err := s.checks.DailyHistoryByTarget(r.Context(), t.ID, 30); err == nil {
				item.DailyUptime = daily
			}
		}

		items = append(items, item)
	}
	return overall, items
}

// handlePublicBadge renders an embeddable Shields.io-style SVG badge at GET /badge/{slug}.svg.
func (s *Server) handlePublicBadge(w http.ResponseWriter, r *http.Request) {
	rawSlug := strings.TrimSpace(r.PathValue("slug"))
	slug := strings.TrimSuffix(rawSlug, ".svg")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	target, err := s.targets.GetBySlug(r.Context(), slug)
	if err != nil || !target.IsActive || !target.IsPublic {
		http.NotFound(w, r)
		return
	}

	now := time.Now().UTC()
	label := target.Name
	if runes := []rune(label); len(runes) > 28 {
		label = string(runes[:28])
	}

	value := strings.ToUpper(string(target.CurrentStatus))
	color := "#64748b" // slate/unknown
	if target.IsInMaintenance(now) {
		value = "MAINTENANCE"
		color = "#3b82f6"
	} else {
		switch target.CurrentStatus {
		case domain.TargetStatusUp:
			color = "#22c55e"
		case domain.TargetStatusDegraded:
			color = "#f59e0b"
		case domain.TargetStatusDown:
			color = "#ef4444"
		}
	}

	if s.checks != nil && !target.IsInMaintenance(now) && target.CurrentStatus != domain.TargetStatusDown {
		since30d := now.Add(-30 * 24 * time.Hour)
		if summary, err := s.checks.SummaryByTarget(r.Context(), target.ID, since30d, 24*30); err == nil && summary.TotalChecks > 0 {
			value = fmt.Sprintf("%s %.2f%%", value, summary.UptimePercent)
		}
	}

	svg := renderBadgeSVG(label, value, color)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, max-age=60")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(svg))
}

func renderBadgeSVG(label, value, color string) string {
	leftW := utf8.RuneCountInString(label)*7 + 16
	if leftW < 54 {
		leftW = 54
	}
	rightW := utf8.RuneCountInString(value)*7 + 16
	if rightW < 54 {
		rightW = 54
	}
	totalW := leftW + rightW
	leftX := leftW / 2
	rightX := leftW + rightW/2

	escLabel := html.EscapeString(label)
	escValue := html.EscapeString(value)

	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
  <linearGradient id="s" x2="0" y2="100%%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="%d" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="%d" height="20" fill="#1e293b"/>
    <rect x="%d" width="%d" height="20" fill="%s"/>
    <rect width="%d" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="%d" y="14">%s</text>
    <text x="%d" y="14" font-weight="bold">%s</text>
  </g>
</svg>`, totalW, escLabel, escValue, totalW, leftW, leftW, rightW, color, totalW, leftX, escLabel, rightX, escValue)
}
