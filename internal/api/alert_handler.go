package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"github.com/Luw17/go-ping-go/internal/domain"
)

const maskedSecretValue = "********"

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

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

	if err := validateAlertChannelConfig(chType, p.Config); err != nil {
		return domain.AlertChannelInput{}, err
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
		case domain.AlertEventDown, domain.AlertEventRecovery, domain.AlertEventDegraded,
			domain.AlertEventSSLExpiring, domain.AlertEventAuditRegression, domain.AlertEventAuditReport:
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
		s := strings.TrimSpace(id)
		if s == "" {
			continue
		}
		if !uuidRegex.MatchString(s) {
			return domain.AlertChannelInput{}, fmt.Errorf("invalid target_id %q: must be a valid UUID", s)
		}
		targetIDs = append(targetIDs, s)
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

func validateAlertChannelConfig(chType domain.AlertChannelType, raw json.RawMessage) error {
	if len(raw) == 0 {
		return fmt.Errorf("config must be a valid JSON object")
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return fmt.Errorf("config must be a valid JSON object")
	}

	switch chType {
	case domain.AlertChannelWebhook:
		var cfg struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(raw, &cfg)
		if !isValidHTTPURL(cfg.URL) {
			return fmt.Errorf("webhook config requires a valid http/https url")
		}
	case domain.AlertChannelDiscord:
		var cfg struct {
			WebhookURL string `json:"webhook_url"`
		}
		_ = json.Unmarshal(raw, &cfg)
		if !isValidHTTPURL(cfg.WebhookURL) {
			return fmt.Errorf("discord config requires a valid http/https webhook_url")
		}
	case domain.AlertChannelTelegram:
		var cfg struct {
			BotToken string `json:"bot_token"`
			ChatID   string `json:"chat_id"`
		}
		_ = json.Unmarshal(raw, &cfg)
		if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
			return fmt.Errorf("telegram config requires bot_token and chat_id")
		}
	case domain.AlertChannelEmail:
		var cfg struct {
			Host string   `json:"host"`
			Port int      `json:"port"`
			From string   `json:"from"`
			To   []string `json:"to"`
		}
		_ = json.Unmarshal(raw, &cfg)
		if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.From) == "" || len(cfg.To) == 0 {
			return fmt.Errorf("email config requires host, from, and to")
		}
		if cfg.Port < 0 || cfg.Port > 65535 {
			return fmt.Errorf("email config port must be between 1 and 65535")
		}
		if strings.ContainsAny(cfg.From, "\r\n") {
			return fmt.Errorf("email config from address is invalid")
		}
		if _, err := mail.ParseAddress(strings.TrimSpace(cfg.From)); err != nil {
			return fmt.Errorf("email config from address is invalid")
		}
		for _, to := range cfg.To {
			to = strings.TrimSpace(to)
			if to == "" || strings.ContainsAny(to, "\r\n") {
				return fmt.Errorf("email config recipient is invalid")
			}
			if _, err := mail.ParseAddress(to); err != nil {
				return fmt.Errorf("email config recipient %q is invalid", to)
			}
		}
	}
	return nil
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func isSensitiveConfigKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "password", "bot_token", "webhook_url", "token", "secret", "api_key", "authorization", "x-api-key":
		return true
	}
	return strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "password")
}

func maskConfigJSON(raw []byte) json.RawMessage {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return raw
	}
	for k, v := range obj {
		if isSensitiveConfigKey(k) {
			if s, ok := v.(string); ok && s != "" {
				obj[k] = maskedSecretValue
			}
			continue
		}
		if strings.EqualFold(k, "headers") {
			if hdrs, ok := v.(map[string]any); ok {
				for hk, hv := range hdrs {
					if isSensitiveConfigKey(hk) {
						if hs, ok := hv.(string); ok && hs != "" {
							hdrs[hk] = maskedSecretValue
						}
					}
				}
			}
		}
	}
	masked, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return masked
}

func mergeMaskedConfig(existingRaw, incomingRaw json.RawMessage) json.RawMessage {
	var existing, incoming map[string]any
	if err := json.Unmarshal(existingRaw, &existing); err != nil || existing == nil {
		return incomingRaw
	}
	if err := json.Unmarshal(incomingRaw, &incoming); err != nil || incoming == nil {
		return incomingRaw
	}
	for k, v := range incoming {
		if isSensitiveConfigKey(k) {
			if s, ok := v.(string); ok && s == maskedSecretValue {
				if orig, exists := existing[k]; exists {
					incoming[k] = orig
				}
			}
			continue
		}
		if strings.EqualFold(k, "headers") {
			inHdrs, ok1 := v.(map[string]any)
			exHdrs, ok2 := existing[k].(map[string]any)
			if ok1 && ok2 {
				for hk, hv := range inHdrs {
					if isSensitiveConfigKey(hk) {
						if hs, ok := hv.(string); ok && hs == maskedSecretValue {
							if orig, exists := exHdrs[hk]; exists {
								inHdrs[hk] = orig
							}
						}
					}
				}
			}
		}
	}
	merged, err := json.Marshal(incoming)
	if err != nil {
		return incomingRaw
	}
	return merged
}

func maskAlertChannel(ch domain.AlertChannel) domain.AlertChannel {
	ch.Config = maskConfigJSON(ch.Config)
	return ch
}

func maskAlertChannels(channels []domain.AlertChannel) []domain.AlertChannel {
	out := make([]domain.AlertChannel, len(channels))
	for i, ch := range channels {
		out[i] = maskAlertChannel(ch)
	}
	return out
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.alertChannels.List(r.Context())
	if err != nil {
		s.logger.Error("list alert channels failed", "error", err)
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": maskAlertChannels(channels)})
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
	writeJSON(w, http.StatusCreated, map[string]any{"data": maskAlertChannel(ch)})
}

func (s *Server) handleGetAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, err := s.alertChannels.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": maskAlertChannel(ch)})
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	var payload alertChannelPayload
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}

	existing, err := s.alertChannels.GetByID(r.Context(), id)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if len(payload.Config) > 0 && json.Valid(payload.Config) {
		payload.Config = mergeMaskedConfig(existing.Config, payload.Config)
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
	writeJSON(w, http.StatusOK, map[string]any{"data": maskAlertChannel(ch)})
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
