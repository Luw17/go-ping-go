package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// Sender delivers a notification event to a specific alert channel.
type Sender interface {
	Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error
}

// WebhookSender sends a structured JSON POST to a generic webhook URL.
type WebhookSender struct {
	client *http.Client
}

type webhookConfig struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

func (s *WebhookSender) Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg webhookConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid webhook config: %w", err)
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return fmt.Errorf("webhook config requires url")
	}

	payload := map[string]any{
		"source":      "go-ping-go",
		"event":       event.Type,
		"message":     event.Message,
		"occurred_at": event.OccurredAt.UTC().Format(time.RFC3339),
		"target": map[string]any{
			"id":   event.Target.ID,
			"name": event.Target.Name,
			"url":  event.Target.URL,
		},
	}
	if event.Incident != nil {
		payload["incident"] = event.Incident
	}

	return postJSON(ctx, s.client, cfg.URL, payload, cfg.Headers)
}

// DiscordSender posts a formatted embed to a Discord webhook URL.
type DiscordSender struct {
	client *http.Client
}

type discordConfig struct {
	WebhookURL string `json:"webhook_url"`
}

func (s *DiscordSender) Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg discordConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid discord config: %w", err)
	}
	if strings.TrimSpace(cfg.WebhookURL) == "" {
		return fmt.Errorf("discord config requires webhook_url")
	}

	color := 0x3b82f6
	switch event.Type {
	case domain.AlertEventDown:
		color = 0xef4444
	case domain.AlertEventRecovery:
		color = 0x22c55e
	case domain.AlertEventSSLExpiring, domain.AlertEventAuditRegression:
		color = 0xf59e0b
	}

	payload := map[string]any{
		"username": "Go Ping Go",
		"embeds": []map[string]any{
			{
				"title":       fmt.Sprintf("[%s] %s", strings.ToUpper(string(event.Type)), event.Target.Name),
				"description": event.Message,
				"url":         event.Target.URL,
				"color":       color,
				"timestamp":   event.OccurredAt.UTC().Format(time.RFC3339),
			},
		},
	}

	return postJSON(ctx, s.client, cfg.WebhookURL, payload, nil)
}

// TelegramSender delivers messages via Telegram Bot API.
type TelegramSender struct {
	client  *http.Client
	baseURL string
}

type telegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

func (s *TelegramSender) Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg telegramConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid telegram config: %w", err)
	}
	if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
		return fmt.Errorf("telegram config requires bot_token and chat_id")
	}

	base := s.baseURL
	if base == "" {
		base = "https://api.telegram.org"
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(base, "/"), cfg.BotToken)

	text := fmt.Sprintf("🔔 Go Ping Go [%s]\n%s", strings.ToUpper(string(event.Type)), event.Message)
	payload := map[string]any{
		"chat_id":                  cfg.ChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}

	return postJSON(ctx, s.client, endpoint, payload, nil)
}

// EmailSender sends notifications over SMTP.
type EmailSender struct{}

type emailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

func (s *EmailSender) Send(_ context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg emailConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid email config: %w", err)
	}
	if cfg.Host == "" || cfg.From == "" || len(cfg.To) == 0 {
		return fmt.Errorf("email config requires host, from, and to")
	}
	port := cfg.Port
	if port <= 0 {
		port = 587
	}

	addr := fmt.Sprintf("%s:%d", cfg.Host, port)
	var auth smtp.Auth
	if cfg.Username != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}

	subject := fmt.Sprintf("[Go Ping Go] %s — %s", strings.ToUpper(string(event.Type)), event.Target.Name)
	body := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n\r\nTarget: %s (%s)\r\nTime: %s\r\n",
		cfg.From,
		strings.Join(cfg.To, ", "),
		subject,
		event.Message,
		event.Target.Name,
		event.Target.URL,
		event.OccurredAt.UTC().Format(time.RFC3339),
	)

	return smtp.SendMail(addr, auth, cfg.From, cfg.To, []byte(body))
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, payload any, extraHeaders map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "GoPingGo-Notifier/1.0")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}
