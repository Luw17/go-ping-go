package notifier

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type stubAlertRepo struct {
	domain.AlertChannelRepository
	channels []domain.AlertChannel

	mu         sync.Mutex
	deliveries int
	lastErr    *string
}

func (r *stubAlertRepo) ListActiveForEvent(_ context.Context, event domain.AlertEvent) ([]domain.AlertChannel, error) {
	var out []domain.AlertChannel
	for _, ch := range r.channels {
		if !ch.IsActive {
			continue
		}
		for _, ev := range ch.Events {
			if ev == event {
				out = append(out, ch)
				break
			}
		}
	}
	return out, nil
}

func (r *stubAlertRepo) RecordDelivery(_ context.Context, _ string, _ time.Time, errMsg *string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliveries++
	r.lastErr = errMsg
	return nil
}

func TestDispatcher_WebhookAndDiscordDelivery(t *testing.T) {
	var mu sync.Mutex
	received := map[string]bool{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received[r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	webhookCfg, _ := json.Marshal(map[string]any{"url": srv.URL + "/webhook"})
	discordCfg, _ := json.Marshal(map[string]any{"webhook_url": srv.URL + "/discord"})

	repo := &stubAlertRepo{
		channels: []domain.AlertChannel{
			{
				ID:       "ch-1",
				Name:     "Generic Webhook",
				Type:     domain.AlertChannelWebhook,
				Config:   webhookCfg,
				Events:   []domain.AlertEvent{domain.AlertEventDown},
				IsActive: true,
			},
			{
				ID:       "ch-2",
				Name:     "Discord Ops",
				Type:     domain.AlertChannelDiscord,
				Config:   discordCfg,
				Events:   []domain.AlertEvent{domain.AlertEventDown, domain.AlertEventRecovery},
				IsActive: true,
			},
		},
	}

	dispatcher := NewDispatcherWithOptions(slog.New(slog.NewTextHandler(io.Discard, nil)), repo, true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		dispatcher.Run(ctx)
		close(done)
	}()

	dispatcher.Publish(ctx, domain.NotificationEvent{
		Type: domain.AlertEventDown,
		Target: domain.Target{
			ID:   "t-1",
			Name: "Main Site",
			URL:  "https://luw17.online",
		},
		Message:    "Main Site is DOWN",
		OccurredAt: time.Now().UTC(),
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		repo.mu.Lock()
		n := repo.deliveries
		repo.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if !received["/webhook"] || !received["/discord"] {
		t.Fatalf("expected both /webhook and /discord deliveries, got %+v", received)
	}
	if repo.lastErr != nil {
		t.Fatalf("expected nil delivery error, got %s", *repo.lastErr)
	}
}

func TestDiscordSender_MultipartPDFAttachment(t *testing.T) {
	var gotContentType string
	var gotPayload string
	var gotFilename string
	var gotFileBytes []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get("Content-Type")
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotPayload = r.FormValue("payload_json")
		f, fh, err := r.FormFile("files[0]")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer f.Close()
		gotFilename = fh.Filename
		gotFileBytes, _ = io.ReadAll(f)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg, _ := json.Marshal(map[string]any{"webhook_url": srv.URL})
	sender := &DiscordSender{client: srv.Client()}

	err := sender.Send(context.Background(), domain.AlertChannel{
		ID:     "ch-1",
		Name:   "Discord",
		Type:   domain.AlertChannelDiscord,
		Config: cfg,
	}, domain.NotificationEvent{
		Type:       domain.AlertEventAuditReport,
		Target:     domain.Target{ID: "t-1", Name: "CMS", URL: "https://cms.luw17.online"},
		Message:    "Health Score: 94/100",
		OccurredAt: time.Now().UTC(),
		Attachment: &domain.NotificationAttachment{
			Filename:    "audit.pdf",
			ContentType: "application/pdf",
			Data:        []byte("%PDF-1.4 fake"),
		},
	})
	if err != nil {
		t.Fatalf("DiscordSender with PDF failed: %v", err)
	}
	if gotPayload == "" || gotFilename != "audit.pdf" || string(gotFileBytes) != "%PDF-1.4 fake" {
		t.Fatalf("unexpected multipart upload: ct=%q file=%q len=%d", gotContentType, gotFilename, len(gotFileBytes))
	}
}

func TestDispatcher_ScopedRoutingAndMaintenanceSuppression(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cfgGlobal, _ := json.Marshal(map[string]any{"url": srv.URL + "/global"})
	cfgTag, _ := json.Marshal(map[string]any{"url": srv.URL + "/prod"})
	cfgOther, _ := json.Marshal(map[string]any{"url": srv.URL + "/other"})

	repo := &stubAlertRepo{
		channels: []domain.AlertChannel{
			{ID: "c1", Name: "Global", Type: domain.AlertChannelWebhook, Config: cfgGlobal, Events: []domain.AlertEvent{domain.AlertEventDown}, IsActive: true},
			{ID: "c2", Name: "ProdTag", Type: domain.AlertChannelWebhook, Config: cfgTag, Events: []domain.AlertEvent{domain.AlertEventDown}, Tags: []string{"prod"}, IsActive: true},
			{ID: "c3", Name: "OtherTarget", Type: domain.AlertChannelWebhook, Config: cfgOther, Events: []domain.AlertEvent{domain.AlertEventDown}, TargetIDs: []string{"t-999"}, IsActive: true},
		},
	}

	d := NewDispatcherWithOptions(slog.New(slog.NewTextHandler(io.Discard, nil)), repo, true)
	now := time.Now().UTC()

	// Normal event should hit /global and /prod, NOT /other
	d.handleEvent(context.Background(), domain.NotificationEvent{
		Type:       domain.AlertEventDown,
		Target:     domain.Target{ID: "t-1", Name: "API", Tags: []string{"prod"}},
		Message:    "down",
		OccurredAt: now,
	})

	// Maintenance event should hit NOTHING
	future := now.Add(30 * time.Minute)
	d.handleEvent(context.Background(), domain.NotificationEvent{
		Type:       domain.AlertEventDown,
		Target:     domain.Target{ID: "t-1", Name: "API", Tags: []string{"prod"}, MaintenanceUntil: &future},
		Message:    "down during maint",
		OccurredAt: now,
	})

	mu.Lock()
	defer mu.Unlock()
	if hits["/global"] != 1 || hits["/prod"] != 1 || hits["/other"] != 0 {
		t.Fatalf("unexpected scoped delivery hits: %+v", hits)
	}
}

func TestTelegramSender_RedactsBotTokenOnError(t *testing.T) {
	secretToken := "123456:SUPER-SECRET-BOT-TOKEN"
	cfg, _ := json.Marshal(map[string]any{"bot_token": secretToken, "chat_id": "999"})
	sender := &TelegramSender{
		client:  &http.Client{Timeout: 200 * time.Millisecond},
		baseURL: "http://127.0.0.1:1", // unreachable port triggers *url.Error containing endpoint URL
	}
	err := sender.Send(context.Background(), domain.AlertChannel{
		ID: "tg-1", Name: "TG", Type: domain.AlertChannelTelegram, Config: cfg,
	}, domain.NotificationEvent{
		Type: domain.AlertEventDown, Target: domain.Target{Name: "API"}, Message: "down",
	})
	if err == nil {
		t.Fatalf("expected error from unreachable Telegram endpoint")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("bot_token leaked in error message: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in error message, got: %s", err.Error())
	}
}

func TestEmailSender_RejectsCRLFHeaderInjection(t *testing.T) {
	cfg, _ := json.Marshal(map[string]any{
		"host": "smtp.example.com",
		"port": 587,
		"from": "alerts@example.com\r\nBcc: evil@attacker.com",
		"to":   []string{"ops@example.com"},
	})
	sender := &EmailSender{}
	err := sender.Send(context.Background(), domain.AlertChannel{
		ID: "em-1", Name: "Email", Type: domain.AlertChannelEmail, Config: cfg,
	}, domain.NotificationEvent{
		Type: domain.AlertEventDown, Target: domain.Target{Name: "API"}, Message: "down",
	})
	if err == nil {
		t.Fatalf("expected CRLF injection in from address to be rejected")
	}
}
