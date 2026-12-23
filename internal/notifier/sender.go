package notifier

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
	"github.com/Luw17/go-ping-go/internal/netguard"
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
	if event.Attachment != nil && len(event.Attachment.Data) > 0 {
		payload["attachment"] = map[string]any{
			"filename":     event.Attachment.Filename,
			"content_type": event.Attachment.ContentType,
			"data_base64":  base64.StdEncoding.EncodeToString(event.Attachment.Data),
		}
	}

	return postJSON(ctx, s.client, cfg.URL, payload, cfg.Headers)
}

const defaultDiscordAvatarURL = "https://raw.githubusercontent.com/Luw17/go-ping-go/main/assets/brand/discord-avatar.png"

// DiscordSender posts a formatted embed (and optional file attachment) to a Discord webhook URL.
type DiscordSender struct {
	client *http.Client
}

type discordConfig struct {
	WebhookURL string `json:"webhook_url"`
	AvatarURL  string `json:"avatar_url,omitempty"`
}

func (s *DiscordSender) Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg discordConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid discord config: %w", err)
	}
	if strings.TrimSpace(cfg.WebhookURL) == "" {
		return fmt.Errorf("discord config requires webhook_url")
	}

	avatarURL := strings.TrimSpace(cfg.AvatarURL)
	if avatarURL == "" {
		avatarURL = defaultDiscordAvatarURL
	}

	color := 0x3b82f6
	switch event.Type {
	case domain.AlertEventDown:
		color = 0xef4444
	case domain.AlertEventRecovery:
		color = 0x22c55e
	case domain.AlertEventSSLExpiring, domain.AlertEventAuditRegression, domain.AlertEventDegraded:
		color = 0xf59e0b
	}

	desc := truncateRunes(event.Message, 4000)

	payload := map[string]any{
		"username":   "Go Ping Go",
		"avatar_url": avatarURL,
		"embeds": []map[string]any{
			{
				"title":       fmt.Sprintf("[%s] %s", strings.ToUpper(string(event.Type)), event.Target.Name),
				"description": desc,
				"url":         event.Target.URL,
				"color":       color,
				"timestamp":   event.OccurredAt.UTC().Format(time.RFC3339),
			},
		},
	}

	if event.Attachment == nil || len(event.Attachment.Data) == 0 {
		return postJSON(ctx, s.client, cfg.WebhookURL, payload, nil)
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal discord payload: %w", err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("payload_json", string(payloadJSON)); err != nil {
		return err
	}
	if err := writeMultipartFile(mw, "files[0]", event.Attachment); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	return postMultipart(ctx, s.client, cfg.WebhookURL, mw.FormDataContentType(), &body)
}

// TelegramSender delivers messages (or PDF documents) via Telegram Bot API.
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
	text := fmt.Sprintf("Go Ping Go [%s]\n%s", strings.ToUpper(string(event.Type)), event.Message)

	if event.Attachment == nil || len(event.Attachment.Data) == 0 {
		endpoint := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(base, "/"), cfg.BotToken)
		payload := map[string]any{
			"chat_id":                  cfg.ChatID,
			"text":                     text,
			"disable_web_page_preview": true,
		}
		return redactSecretErr(postJSON(ctx, s.client, endpoint, payload, nil), cfg.BotToken)
	}

	// Telegram sendDocument caption limit is 1024 characters.
	caption := truncateRunes(text, 1000)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("chat_id", cfg.ChatID); err != nil {
		return err
	}
	if err := mw.WriteField("caption", caption); err != nil {
		return err
	}
	if err := writeMultipartFile(mw, "document", event.Attachment); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendDocument", strings.TrimRight(base, "/"), cfg.BotToken)
	return redactSecretErr(postMultipart(ctx, s.client, endpoint, mw.FormDataContentType(), &body), cfg.BotToken)
}

// EmailSender sends notifications (with optional PDF attachment) over SMTP.
type EmailSender struct {
	dialContext netguard.DialContextFunc
}

type emailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

func (s *EmailSender) Send(ctx context.Context, channel domain.AlertChannel, event domain.NotificationEvent) error {
	var cfg emailConfig
	if err := json.Unmarshal(channel.Config, &cfg); err != nil {
		return fmt.Errorf("invalid email config: %w", err)
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.From = strings.TrimSpace(cfg.From)
	if cfg.Host == "" || cfg.From == "" || len(cfg.To) == 0 {
		return fmt.Errorf("email config requires host, from, and to")
	}
	if containsCRLF(cfg.From) {
		return fmt.Errorf("invalid email from address")
	}
	fromAddr, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return fmt.Errorf("invalid email from address: %w", err)
	}
	cleanTo := make([]string, 0, len(cfg.To))
	for _, rawTo := range cfg.To {
		rawTo = strings.TrimSpace(rawTo)
		if rawTo == "" || containsCRLF(rawTo) {
			return fmt.Errorf("invalid email recipient address")
		}
		parsed, err := mail.ParseAddress(rawTo)
		if err != nil {
			return fmt.Errorf("invalid email recipient %q: %w", rawTo, err)
		}
		cleanTo = append(cleanTo, parsed.Address)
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

	subject := sanitizeSMTPHeader(fmt.Sprintf("[Go Ping Go] %s — %s", strings.ToUpper(string(event.Type)), event.Target.Name))
	plainBody := fmt.Sprintf("%s\r\n\r\nTarget: %s (%s)\r\nTime: %s\r\n",
		event.Message,
		event.Target.Name,
		event.Target.URL,
		event.OccurredAt.UTC().Format(time.RFC3339),
	)

	var msg bytes.Buffer
	if event.Attachment == nil || len(event.Attachment.Data) == 0 {
		fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
			sanitizeSMTPHeader(fromAddr.Address), strings.Join(cleanTo, ", "), subject, plainBody)
	} else {
		boundary := "GOPINGGO-BOUNDARY-7F2A91"
		fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%s\r\n\r\n",
			sanitizeSMTPHeader(fromAddr.Address), strings.Join(cleanTo, ", "), subject, boundary)
		fmt.Fprintf(&msg, "--%s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n", boundary, plainBody)
		ct := sanitizeSMTPHeader(event.Attachment.ContentType)
		if ct == "" {
			ct = "application/pdf"
		}
		filename := sanitizeSMTPHeader(event.Attachment.Filename)
		if filename == "" {
			filename = "attachment.bin"
		}
		fmt.Fprintf(&msg, "--%s\r\nContent-Type: %s; name=%q\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=%q\r\n\r\n",
			boundary, ct, filename, filename)
		encoded := base64.StdEncoding.EncodeToString(event.Attachment.Data)
		for i := 0; i < len(encoded); i += 76 {
			end := i + 76
			if end > len(encoded) {
				end = len(encoded)
			}
			msg.WriteString(encoded[i:end] + "\r\n")
		}
		fmt.Fprintf(&msg, "--%s--\r\n", boundary)
	}

	return s.sendSMTPWithContext(ctx, addr, cfg.Host, auth, fromAddr.Address, cleanTo, msg.Bytes())
}

func (s *EmailSender) sendSMTPWithContext(ctx context.Context, addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	dialFn := s.dialContext
	if dialFn == nil {
		dialFn = netguard.NewDialContext(10*time.Second, 0, false)
	}

	conn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial failed: %w", err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(15 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp handshake failed: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}); err != nil {
			return fmt.Errorf("smtp starttls failed: %w", err)
		}
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp mail from failed: %w", err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp rcpt failed: %w", err)
		}
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data failed: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write failed: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp commit failed: %w", err)
	}
	return client.Quit()
}

func sanitizeSMTPHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func redactSecretErr(err error, secret string) error {
	if err == nil || secret == "" {
		return err
	}
	msg := strings.ReplaceAll(err.Error(), secret, "[REDACTED]")
	return errors.New(msg)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func writeMultipartFile(mw *multipart.Writer, fieldName string, att *domain.NotificationAttachment) error {
	ct := att.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, fieldName, att.Filename))
	h.Set("Content-Type", ct)
	part, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = part.Write(att.Data)
	return err
}

func postMultipart(ctx context.Context, client *http.Client, endpoint, contentType string, body *bytes.Buffer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return fmt.Errorf("create multipart request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "GoPingGo-Notifier/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}
