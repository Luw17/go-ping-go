package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// handleMetrics exposes Prometheus-compatible metrics at GET /metrics.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	targets, err := s.targets.List(r.Context())
	if err != nil {
		s.logger.Error("metrics list targets failed", "error", err)
		http.Error(w, "failed to collect metrics", http.StatusInternalServerError)
		return
	}

	var openIncidents int
	if s.incidents != nil {
		if incs, err := s.incidents.ListRecent(r.Context(), 200); err == nil {
			for _, inc := range incs {
				if inc.Status == domain.IncidentStatusOpen {
					openIncidents++
				}
			}
		}
	}

	now := time.Now().UTC()
	var b strings.Builder

	b.WriteString("# HELP gopinggo_targets_total Total number of configured targets.\n")
	b.WriteString("# TYPE gopinggo_targets_total gauge\n")
	fmt.Fprintf(&b, "gopinggo_targets_total %d\n", len(targets))

	b.WriteString("# HELP gopinggo_incidents_open_total Current number of open incidents.\n")
	b.WriteString("# TYPE gopinggo_incidents_open_total gauge\n")
	fmt.Fprintf(&b, "gopinggo_incidents_open_total %d\n", openIncidents)

	b.WriteString("# HELP gopinggo_target_up Target availability (1=up/degraded, 0=down/unknown).\n")
	b.WriteString("# TYPE gopinggo_target_up gauge\n")
	for _, t := range targets {
		val := 0
		if t.CurrentStatus == domain.TargetStatusUp || t.CurrentStatus == domain.TargetStatusDegraded {
			val = 1
		}
		fmt.Fprintf(&b, "gopinggo_target_up{id=\"%s\",name=\"%s\",url=\"%s\",type=\"%s\"} %d\n",
			escapePromLabel(t.ID), escapePromLabel(t.Name), escapePromLabel(t.URL), escapePromLabel(string(t.TargetType)), val)
	}

	b.WriteString("# HELP gopinggo_target_degraded Whether target is currently in degraded latency state (1=degraded, 0=otherwise).\n")
	b.WriteString("# TYPE gopinggo_target_degraded gauge\n")
	for _, t := range targets {
		val := 0
		if t.CurrentStatus == domain.TargetStatusDegraded {
			val = 1
		}
		fmt.Fprintf(&b, "gopinggo_target_degraded{id=\"%s\",name=\"%s\"} %d\n",
			escapePromLabel(t.ID), escapePromLabel(t.Name), val)
	}

	b.WriteString("# HELP gopinggo_target_consecutive_failures Consecutive failed checks for a target.\n")
	b.WriteString("# TYPE gopinggo_target_consecutive_failures gauge\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "gopinggo_target_consecutive_failures{id=\"%s\",name=\"%s\"} %d\n",
			escapePromLabel(t.ID), escapePromLabel(t.Name), t.ConsecutiveFailures)
	}

	b.WriteString("# HELP gopinggo_target_health_score Latest technical/security/SEO Health Score (0-100).\n")
	b.WriteString("# TYPE gopinggo_target_health_score gauge\n")
	for _, t := range targets {
		if t.LastAuditScore != nil {
			fmt.Fprintf(&b, "gopinggo_target_health_score{id=\"%s\",name=\"%s\"} %d\n",
				escapePromLabel(t.ID), escapePromLabel(t.Name), *t.LastAuditScore)
		}
	}

	b.WriteString("# HELP gopinggo_target_ssl_days_remaining Days until TLS certificate expiration.\n")
	b.WriteString("# TYPE gopinggo_target_ssl_days_remaining gauge\n")
	for _, t := range targets {
		if t.SSLExpiresAt != nil {
			days := t.SSLExpiresAt.Sub(now).Hours() / 24
			fmt.Fprintf(&b, "gopinggo_target_ssl_days_remaining{id=\"%s\",name=\"%s\"} %.2f\n",
				escapePromLabel(t.ID), escapePromLabel(t.Name), days)
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

var promLabelReplacer = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
	"\r", "",
)

func escapePromLabel(s string) string {
	return promLabelReplacer.Replace(s)
}
