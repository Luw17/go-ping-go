package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type targetPayload struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	Slug               *string           `json:"slug"`
	Method             string            `json:"method"`
	ExpectedStatus     int               `json:"expected_status"`
	Headers            map[string]string `json:"headers"`
	TimeoutMS          int               `json:"timeout_ms"`
	CheckIntervalSec   int               `json:"check_interval_sec"`
	RetryCount         *int              `json:"retry_count"`
	RetryDelaySec      int               `json:"retry_delay_sec"`
	AuditEnabled       *bool             `json:"audit_enabled"`
	AuditIntervalHours int               `json:"audit_interval_hours"`
	IsActive           *bool             `json:"is_active"`
	IsPublic           *bool             `json:"is_public"`
}

func (p targetPayload) validateAndNormalize() (domain.CreateTargetInput, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return domain.CreateTargetInput{}, fmt.Errorf("name is required")
	}

	rawURL := strings.TrimSpace(p.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return domain.CreateTargetInput{}, fmt.Errorf("url must be a valid http or https URL")
	}

	var slug *string
	if p.Slug != nil {
		s := strings.TrimSpace(*p.Slug)
		if s != "" {
			slug = &s
		}
	}

	method := strings.ToUpper(strings.TrimSpace(p.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodOptions:
	default:
		return domain.CreateTargetInput{}, fmt.Errorf("unsupported HTTP method %q", method)
	}

	expectedStatus := p.ExpectedStatus
	if expectedStatus == 0 {
		expectedStatus = http.StatusOK
	}
	if expectedStatus < 100 || expectedStatus > 599 {
		return domain.CreateTargetInput{}, fmt.Errorf("expected_status must be between 100 and 599")
	}

	timeoutMS := p.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 10000
	}
	if timeoutMS > 60000 {
		timeoutMS = 60000
	}

	intervalSec := p.CheckIntervalSec
	if intervalSec <= 0 {
		intervalSec = 60
	}
	if intervalSec < 10 {
		return domain.CreateTargetInput{}, fmt.Errorf("check_interval_sec must be at least 10 seconds")
	}

	retryCount := 2
	if p.RetryCount != nil {
		retryCount = *p.RetryCount
	}
	if retryCount < 0 || retryCount > 5 {
		return domain.CreateTargetInput{}, fmt.Errorf("retry_count must be between 0 and 5")
	}

	retryDelaySec := p.RetryDelaySec
	if retryDelaySec <= 0 {
		retryDelaySec = 5
	}
	if retryDelaySec > 30 {
		retryDelaySec = 30
	}

	auditEnabled := true
	if p.AuditEnabled != nil {
		auditEnabled = *p.AuditEnabled
	}

	auditIntervalHours := p.AuditIntervalHours
	if auditIntervalHours <= 0 {
		auditIntervalHours = 24
	}

	isActive := true
	if p.IsActive != nil {
		isActive = *p.IsActive
	}

	isPublic := false
	if p.IsPublic != nil {
		isPublic = *p.IsPublic
	}

	headers := p.Headers
	if headers == nil {
		headers = map[string]string{}
	}

	return domain.CreateTargetInput{
		Name:               name,
		URL:                rawURL,
		Slug:               slug,
		Method:             method,
		ExpectedStatus:     expectedStatus,
		Headers:            headers,
		TimeoutMS:          timeoutMS,
		CheckIntervalSec:   intervalSec,
		RetryCount:         retryCount,
		RetryDelaySec:      retryDelaySec,
		AuditEnabled:       auditEnabled,
		AuditIntervalHours: auditIntervalHours,
		IsActive:           isActive,
		IsPublic:           isPublic,
	}, nil
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	targets, err := s.targets.List(r.Context())
	if err != nil {
		s.logger.Error("list targets failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": targets})
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var payload targetPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	in, err := payload.validateAndNormalize()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target, err := s.targets.Create(r.Context(), in)
	if err != nil {
		s.logger.Error("create target failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": target})
}

func (s *Server) handleGetTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	target, err := s.targets.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": target})
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var payload targetPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	in, err := payload.validateAndNormalize()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target, err := s.targets.Update(r.Context(), id, domain.UpdateTargetInput(in))
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": target})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.targets.Delete(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListTargetChecks(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.targets.GetByID(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}

	limit := parseIntQuery(r, "limit", 50, 1, 500)
	checks, err := s.checks.ListByTarget(r.Context(), id, limit)
	if err != nil {
		s.logger.Error("list target checks failed", "target_id", id, "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": checks})
}

func (s *Server) handleTargetUptime(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.targets.GetByID(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}

	hours := parseIntQuery(r, "hours", 24, 1, 24*90)
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour)

	summary, err := s.checks.SummaryByTarget(r.Context(), id, since, hours)
	if err != nil {
		s.logger.Error("target uptime summary failed", "target_id", id, "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": summary})
}

func (s *Server) handleListTargetIncidents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.targets.GetByID(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}

	limit := parseIntQuery(r, "limit", 50, 1, 200)
	incidents, err := s.incidents.ListByTarget(r.Context(), id, limit)
	if err != nil {
		s.logger.Error("list target incidents failed", "target_id", id, "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": incidents})
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	limit := parseIntQuery(r, "limit", 50, 1, 200)
	incidents, err := s.incidents.ListRecent(r.Context(), limit)
	if err != nil {
		s.logger.Error("list recent incidents failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": incidents})
}
