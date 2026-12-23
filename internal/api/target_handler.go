package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

var validSlugRegex = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

type targetPayload struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	Slug               *string           `json:"slug"`
	TargetType         string            `json:"target_type"`
	Method             string            `json:"method"`
	ExpectedStatus     int               `json:"expected_status"`
	Headers            map[string]string `json:"headers"`
	TimeoutMS          int               `json:"timeout_ms"`
	DegradedMS         int               `json:"degraded_ms"`
	Keyword            *string           `json:"keyword"`
	KeywordShouldExist *bool             `json:"keyword_should_exist"`
	HeartbeatToken     *string           `json:"heartbeat_token"`
	Tags               []string          `json:"tags"`
	MaintenanceUntil   *string           `json:"maintenance_until"`
	CheckIntervalSec   int               `json:"check_interval_sec"`
	RetryCount         *int              `json:"retry_count"`
	RetryDelaySec      int               `json:"retry_delay_sec"`
	AuditEnabled       *bool             `json:"audit_enabled"`
	AuditIntervalHours int               `json:"audit_interval_hours"`
	IsActive           *bool             `json:"is_active"`
	IsPublic           *bool             `json:"is_public"`
}

func (p targetPayload) validateAndNormalize(isCreate bool) (domain.CreateTargetInput, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return domain.CreateTargetInput{}, fmt.Errorf("name is required")
	}

	targetType := domain.TargetType(strings.ToLower(strings.TrimSpace(p.TargetType)))
	if targetType == "" {
		targetType = domain.TargetTypeHTTP
	}
	switch targetType {
	case domain.TargetTypeHTTP, domain.TargetTypeTCP, domain.TargetTypeDNS, domain.TargetTypeHeartbeat:
	default:
		return domain.CreateTargetInput{}, fmt.Errorf("target_type must be one of: http, tcp, dns, heartbeat")
	}

	rawURL := strings.TrimSpace(p.URL)
	switch targetType {
	case domain.TargetTypeHTTP:
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return domain.CreateTargetInput{}, fmt.Errorf("url must be a valid http or https URL")
		}
	case domain.TargetTypeTCP:
		hostPort := rawURL
		if strings.Contains(hostPort, "://") {
			if parsed, err := url.Parse(hostPort); err == nil && parsed.Host != "" {
				hostPort = parsed.Host
			}
		}
		host, portStr, err := net.SplitHostPort(hostPort)
		if err != nil || strings.TrimSpace(host) == "" {
			return domain.CreateTargetInput{}, fmt.Errorf("url for tcp target must be host:port (e.g. db.example.com:5432)")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return domain.CreateTargetInput{}, fmt.Errorf("tcp port must be an integer between 1 and 65535")
		}
	case domain.TargetTypeDNS:
		if rawURL == "" {
			return domain.CreateTargetInput{}, fmt.Errorf("url for dns target must be a hostname (e.g. luw17.online)")
		}
	case domain.TargetTypeHeartbeat:
		if rawURL == "" {
			rawURL = "heartbeat://" + slugify(name)
		}
	}

	var slug *string
	if p.Slug != nil {
		s := strings.TrimSpace(*p.Slug)
		if s != "" {
			if len(s) > 64 || !validSlugRegex.MatchString(s) {
				return domain.CreateTargetInput{}, fmt.Errorf("slug must be lowercase alphanumeric with hyphens only (max 64 chars)")
			}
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
	if timeoutMS == 0 {
		timeoutMS = 10000
	} else if timeoutMS < 500 || timeoutMS > 60000 {
		return domain.CreateTargetInput{}, fmt.Errorf("timeout_ms must be between 500 and 60000")
	}

	degradedMS := p.DegradedMS
	if degradedMS < 0 {
		return domain.CreateTargetInput{}, fmt.Errorf("degraded_ms must be >= 0")
	}

	var keyword *string
	if p.Keyword != nil {
		k := strings.TrimSpace(*p.Keyword)
		if k != "" {
			keyword = &k
		}
	}
	keywordShouldExist := true
	if p.KeywordShouldExist != nil {
		keywordShouldExist = *p.KeywordShouldExist
	}

	var heartbeatToken *string
	if p.HeartbeatToken != nil && strings.TrimSpace(*p.HeartbeatToken) != "" {
		tok := strings.TrimSpace(*p.HeartbeatToken)
		heartbeatToken = &tok
	} else if targetType == domain.TargetTypeHeartbeat && isCreate {
		tok := generateRandomToken(12)
		heartbeatToken = &tok
	}

	tags := normalizeTags(p.Tags)

	var maintUntil *time.Time
	if p.MaintenanceUntil != nil && strings.TrimSpace(*p.MaintenanceUntil) != "" {
		raw := strings.TrimSpace(*p.MaintenanceUntil)
		parsedTime, err := parseTimestamp(raw)
		if err != nil {
			return domain.CreateTargetInput{}, fmt.Errorf("maintenance_until must be RFC3339 timestamp: %w", err)
		}
		maintUntil = &parsedTime
	}

	intervalSec := p.CheckIntervalSec
	if intervalSec == 0 {
		intervalSec = 60
	} else if intervalSec < 10 || intervalSec > 86400 {
		return domain.CreateTargetInput{}, fmt.Errorf("check_interval_sec must be between 10 and 86400 seconds")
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

	auditEnabled := targetType == domain.TargetTypeHTTP
	if p.AuditEnabled != nil {
		auditEnabled = *p.AuditEnabled && targetType == domain.TargetTypeHTTP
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
		TargetType:         targetType,
		Method:             method,
		ExpectedStatus:     expectedStatus,
		Headers:            headers,
		TimeoutMS:          timeoutMS,
		DegradedMS:         degradedMS,
		Keyword:            keyword,
		KeywordShouldExist: keywordShouldExist,
		HeartbeatToken:     heartbeatToken,
		Tags:               tags,
		MaintenanceUntil:   maintUntil,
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

	in, err := payload.validateAndNormalize(true)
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

	in, err := payload.validateAndNormalize(false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if in.TargetType == domain.TargetTypeHeartbeat && in.HeartbeatToken == nil {
		existing, err := s.targets.GetByID(r.Context(), id)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		if existing.HeartbeatToken == nil || strings.TrimSpace(*existing.HeartbeatToken) == "" {
			tok := generateRandomToken(12)
			in.HeartbeatToken = &tok
		}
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

func (s *Server) handleTargetDailyUptime(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.targets.GetByID(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}

	days := parseIntQuery(r, "days", 30, 1, 90)
	points, err := s.checks.DailyHistoryByTarget(r.Context(), id, days)
	if err != nil {
		s.logger.Error("target daily uptime failed", "target_id", id, "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": points})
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

// handleHeartbeatPing receives inbound Dead Man's Switch pings for heartbeat targets.
func (s *Server) handleHeartbeatPing(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	if token == "" {
		writeError(w, http.StatusBadRequest, "missing heartbeat token")
		return
	}

	target, err := s.targets.GetByHeartbeatToken(r.Context(), token)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if !target.IsActive {
		writeError(w, http.StatusConflict, "target is paused")
		return
	}

	now := time.Now().UTC()
	interval := target.CheckIntervalSec
	if interval < 10 {
		interval = 60
	}
	nextCheck := now.Add(time.Duration(interval) * time.Second)

	code := http.StatusOK
	zero := 0
	if _, err := s.checks.Create(r.Context(), domain.Check{
		TargetID:   target.ID,
		Status:     domain.TargetStatusUp,
		StatusCode: &code,
		TotalMS:    &zero,
		CheckedAt:  now,
	}); err != nil {
		s.logger.Error("record heartbeat check failed", "target_id", target.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to record heartbeat")
		return
	}

	if err := s.targets.UpdateCheckState(r.Context(), domain.TargetCheckStateUpdate{
		TargetID:            target.ID,
		Status:              domain.TargetStatusUp,
		ConsecutiveFailures: 0,
		LastCheckedAt:       &now,
		NextCheckAt:         nextCheck,
	}); err != nil {
		s.logger.Error("update heartbeat target state failed", "target_id", target.ID, "error", err)
		writeError(w, http.StatusInternalServerError, "failed to update target state")
		return
	}

	if resolved, err := s.incidents.ResolveOpen(r.Context(), target.ID, now); err == nil && resolved != nil {
		if s.publisher != nil && !target.IsInMaintenance(now) {
			s.publisher.Publish(r.Context(), domain.NotificationEvent{
				Type:       domain.AlertEventRecovery,
				Target:     target,
				Incident:   resolved,
				Message:    fmt.Sprintf("%s heartbeat RECOVERED", target.Name),
				OccurredAt: now,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"target":        target.Name,
		"received_at":   now,
		"next_due_at":   nextCheck,
	})
}

func normalizeTags(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, t := range raw {
		s := strings.ToLower(strings.TrimSpace(t))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func generateRandomToken(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("hb%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' || r == '_' {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "job"
	}
	return res
}

func parseTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02T15:04", raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid format %q", raw)
}
