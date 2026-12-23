package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Luw17/go-ping-go/internal/auditor"
	"github.com/Luw17/go-ping-go/internal/domain"
	"github.com/Luw17/go-ping-go/internal/notifier"
)

// AuditRunner triggers an on-demand audit for a target.
type AuditRunner interface {
	RunForTarget(ctx context.Context, target domain.Target, trigger domain.AuditTrigger) (domain.Audit, error)
}

// DirectAlertSender delivers an explicit notification to chosen (or all active) channels.
type DirectAlertSender interface {
	SendDirect(ctx context.Context, channelIDs []string, event domain.NotificationEvent) ([]notifier.DeliveryResult, error)
}

func (s *Server) handleTriggerAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	target, err := s.targets.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if target.TargetType != domain.TargetTypeHTTP {
		writeError(w, http.StatusBadRequest, "audits are only supported for http targets")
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

func (s *Server) handleAuditDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	currAudit, err := s.audits.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if currAudit.Status != domain.AuditStatusCompleted {
		writeError(w, http.StatusBadRequest, "cannot diff an incomplete or failed audit")
		return
	}

	var baseAudit *domain.Audit
	if againstID := r.URL.Query().Get("against"); againstID != "" {
		a, err := s.audits.GetByID(r.Context(), againstID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if a.Status != domain.AuditStatusCompleted {
			writeError(w, http.StatusBadRequest, "baseline audit is not completed")
			return
		}
		if a.TargetID != currAudit.TargetID {
			writeError(w, http.StatusBadRequest, "baseline audit belongs to a different target")
			return
		}
		baseAudit = &a
	} else {
		list, err := s.audits.ListByTarget(r.Context(), currAudit.TargetID, 20)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		foundCurr := false
		for i := range list {
			if list[i].ID == currAudit.ID {
				foundCurr = true
				continue
			}
			if foundCurr && list[i].Status == domain.AuditStatusCompleted {
				baseAudit = &list[i]
				break
			}
		}
	}

	if baseAudit == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"has_baseline": false,
			},
		})
		return
	}

	baseRep, _, err := decodeAuditData(*baseAudit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decode baseline audit")
		return
	}
	currRep, _, err := decodeAuditData(currAudit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decode current audit")
		return
	}

	diff := auditor.CompareReports(baseRep, currRep)
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"has_baseline":     true,
			"base_audit_id":    baseAudit.ID,
			"base_created_at":  baseAudit.CreatedAt,
			"curr_audit_id":    currAudit.ID,
			"curr_created_at":  currAudit.CreatedAt,
			"diff":             diff,
		},
	})
}

func (s *Server) handleAuditPDF(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	audit, err := s.audits.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if audit.Status != domain.AuditStatusCompleted {
		writeError(w, http.StatusBadRequest, "cannot generate PDF for an incomplete or failed audit")
		return
	}

	target, err := s.targets.GetByID(r.Context(), audit.TargetID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	report, regressions, err := decodeAuditData(audit)
	if err != nil {
		s.logger.Error("decode audit data failed", "audit_id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to decode audit report")
		return
	}

	pdfBytes, err := auditor.RenderPDF(target.Name, string(audit.TriggerType), report, regressions)
	if err != nil {
		s.logger.Error("render audit pdf failed", "audit_id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to generate PDF")
		return
	}

	filename := auditor.PDFFilename(target.Name, report.AuditedAt)
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(pdfBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pdfBytes)
}

type notifyAuditPayload struct {
	ChannelIDs []string `json:"channel_ids"`
	IncludePDF bool     `json:"include_pdf"`
}

func (s *Server) handleNotifyAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	audit, err := s.audits.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if audit.Status != domain.AuditStatusCompleted {
		writeError(w, http.StatusBadRequest, "cannot notify an incomplete or failed audit")
		return
	}
	if s.directAlertSender == nil {
		writeError(w, http.StatusServiceUnavailable, "notifier not configured")
		return
	}

	var payload notifyAuditPayload
	if err := decodeJSON(r, &payload); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	target, err := s.targets.GetByID(r.Context(), audit.TargetID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	report, regressions, err := decodeAuditData(audit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decode audit report")
		return
	}

	var attachment *domain.NotificationAttachment
	if payload.IncludePDF {
		pdfBytes, err := auditor.RenderPDF(target.Name, string(audit.TriggerType), report, regressions)
		if err != nil {
			s.logger.Error("render audit pdf for notify failed", "audit_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to generate PDF attachment")
			return
		}
		attachment = &domain.NotificationAttachment{
			Filename:    auditor.PDFFilename(target.Name, report.AuditedAt),
			ContentType: "application/pdf",
			Data:        pdfBytes,
		}
	}

	event := domain.NotificationEvent{
		Type:       domain.AlertEventAuditReport,
		Target:     target,
		Message:    auditor.FormatSummaryText(target.Name, report, regressions),
		Attachment: attachment,
		OccurredAt: time.Now().UTC(),
	}

	results, err := s.directAlertSender.SendDirect(r.Context(), payload.ChannelIDs, event)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"data": results})
}

func decodeAuditData(audit domain.Audit) (auditor.Report, []auditor.Regression, error) {
	var report auditor.Report
	if err := json.Unmarshal(audit.Report, &report); err != nil {
		return auditor.Report{}, nil, err
	}
	var regressions []auditor.Regression
	if len(audit.Regressions) > 0 {
		_ = json.Unmarshal(audit.Regressions, &regressions)
	}
	return report, regressions, nil
}
