package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// AlertTester sends a test notification to a configured alert channel.
type AlertTester interface {
	SendTest(ctx context.Context, channel domain.AlertChannel) error
}

type alertChannelPayload struct {
	Name      string              `json:"name"`
	Type      string              `json:"type"`
	Config    json.RawMessage     `json:"config"`
	Events    []domain.AlertEvent `json:"events"`
	TargetIDs []string            `json:"target_ids"`
	Tags      []string            `json:"tags"`
	IsActive  *bool               `json:"is_active"`
}

func (p alertChannelPayload) validate() (domain.AlertChannelInput, error) {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return domain.AlertChannelInput{}, fmt.Errorf("name is required")
	}

	chType := domain.AlertChannelType(strings.ToLower(strings.TrimSpace(p.Type)))
	switch chType {
	case domain.AlertChannelDiscord, domain.AlertChannelTelegram, domain.AlertChannelWebhook, domain.AlertChannelEmail:
	default:
		return domain.AlertChannelInput{}, fmt.Errorf("type must be one of: discord, telegram, webhook, email")
	}

	if len(p.Config) == 0 || !json.Valid(p.Config) {
		return domain.AlertChannelInput{}, fmt.Errorf("config must be a valid JSON object")
	}

	events := p.Events
	if len(events) == 0 {
		events = []domain.AlertEvent{
			domain.AlertEventDown,
			domain.AlertEventRecovery,
			domain.AlertEventDegraded,
			domain.AlertEventSSLExpiring,
			domain.AlertEventAuditRegression,
		}
	}
	for _, ev := range events {
		switch ev {
		case domain.AlertEventDown, domain.AlertEventRecovery, domain.AlertEventDegraded, domain.AlertEventSSLExpiring, domain.AlertEventAuditRegression:
		default:
			return domain.AlertChannelInput{}, fmt.Errorf("unsupported event %q", ev)
		}
	}

	isActive := true
	if p.IsActive != nil {
		isActive = *p.IsActive
	}

	targetIDs := make([]string, 0, len(p.TargetIDs))
	for _, id := range p.TargetIDs {
		if s := strings.TrimSpace(id); s != "" {
			targetIDs = append(targetIDs, s)
		}
	}

	return domain.AlertChannelInput{
		Name:      name,
		Type:      chType,
		Config:    p.Config,
		Events:    events,
		TargetIDs: targetIDs,
		Tags:      normalizeTags(p.Tags),
		IsActive:  isActive,
	}, nil
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.alertChannels.List(r.Context())
	if err != nil {
		s.logger.Error("list alert channels failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": channels})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	var payload alertChannelPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	in, err := payload.validate()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ch, err := s.alertChannels.Create(r.Context(), in)
	if err != nil {
		s.logger.Error("create alert channel failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": ch})
}

func (s *Server) handleGetAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, err := s.alertChannels.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": ch})
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var payload alertChannelPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	in, err := payload.validate()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ch, err := s.alertChannels.Update(r.Context(), id, in)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": ch})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.alertChannels.Delete(r.Context(), id); err != nil {
		writeDomainError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, err := s.alertChannels.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if s.alertTester == nil {
		writeError(w, http.StatusServiceUnavailable, "notifier not configured")
		return
	}
	if err := s.alertTester.SendTest(r.Context(), ch); err != nil {
		writeError(w, http.StatusBadGateway, "test delivery failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}
