package notifier

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

	dispatcher := NewDispatcher(slog.New(slog.NewTextHandler(io.Discard, nil)), repo)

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
