package api

import (
	"context"
	"net/http"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// AuditRunner triggers an on-demand audit for a target.
type AuditRunner interface {
	RunForTarget(ctx context.Context, target domain.Target, trigger domain.AuditTrigger) (domain.Audit, error)
}

func (s *Server) handleTriggerAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	target, err := s.targets.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	if s.auditRunner == nil {
		writeError(w, http.StatusServiceUnavailable, "auditor not configured")
		return
	}

	audit, err := s.auditRunner.RunForTarget(r.Context(), target, domain.AuditTriggerManual)
	if err != nil {
		s.logger.Error("manual audit failed", "target_id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "audit execution failed")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"data": audit})
}

func (s *Server) handleListTargetAudits(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.targets.GetByID(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}

	limit := parseIntQuery(r, "limit", 20, 1, 100)
	audits, err := s.audits.ListByTarget(r.Context(), id, limit)
	if err != nil {
		s.logger.Error("list target audits failed", "target_id", id, "error", err)
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"data": audits})
}

func (s *Server) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	audit, err := s.audits.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"data": audit})
}
