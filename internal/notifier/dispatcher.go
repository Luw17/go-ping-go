package notifier

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

// Dispatcher asynchronously delivers domain.NotificationEvents to all matching active channels.
type Dispatcher struct {
	logger   *slog.Logger
	channels domain.AlertChannelRepository
	senders  map[domain.AlertChannelType]Sender
	queue    chan domain.NotificationEvent
}

func NewDispatcher(logger *slog.Logger, channels domain.AlertChannelRepository) *Dispatcher {
	client := &http.Client{Timeout: 10 * time.Second}
	return &Dispatcher{
		logger:   logger,
		channels: channels,
		senders: map[domain.AlertChannelType]Sender{
			domain.AlertChannelWebhook:  &WebhookSender{client: client},
			domain.AlertChannelDiscord:  &DiscordSender{client: client},
			domain.AlertChannelTelegram: &TelegramSender{client: client},
			domain.AlertChannelEmail:    &EmailSender{},
		},
		queue: make(chan domain.NotificationEvent, 128),
	}
}

// Publish enqueues an event without blocking the caller.
func (d *Dispatcher) Publish(_ context.Context, event domain.NotificationEvent) {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	select {
	case d.queue <- event:
	default:
		d.logger.Warn("notification queue full, dropping event", "type", event.Type, "target", event.Target.Name)
	}
}

// Run processes queued notification events until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	d.logger.Info("notification dispatcher started")
	for {
		select {
		case <-ctx.Done():
			d.logger.Info("notification dispatcher stopped")
			return
		case event := <-d.queue:
			d.handleEvent(ctx, event)
		}
	}
}

// SendTest synchronously sends a test event to a single alert channel.
func (d *Dispatcher) SendTest(ctx context.Context, channel domain.AlertChannel) error {
	sender, ok := d.senders[channel.Type]
	if !ok {
		return fmt.Errorf("unsupported channel type %q", channel.Type)
	}

	now := time.Now().UTC()
	event := domain.NotificationEvent{
		Type: domain.AlertEventRecovery,
		Target: domain.Target{
			ID:   "test",
			Name: "Go Ping Go Test",
			URL:  "https://github.com/Luw17/go-ping-go",
		},
		Message:    "Notificação de teste enviada com sucesso pelo Go Ping Go.",
		OccurredAt: now,
	}

	err := sender.Send(ctx, channel, event)
	var errMsg *string
	if err != nil {
		s := err.Error()
		errMsg = &s
	}
	_ = d.channels.RecordDelivery(ctx, channel.ID, now, errMsg)
	return err
}

// DeliveryResult summarizes the delivery outcome for one alert channel.
type DeliveryResult struct {
	ChannelID   string `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	Type        string `json:"type"`
	Sent        bool   `json:"sent"`
	Error       string `json:"error,omitempty"`
}

// SendDirect synchronously delivers an event to specific channels (or all active channels if channelIDs is empty).
func (d *Dispatcher) SendDirect(ctx context.Context, channelIDs []string, event domain.NotificationEvent) ([]DeliveryResult, error) {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}

	var targets []domain.AlertChannel
	if len(channelIDs) == 0 {
		all, err := d.channels.List(ctx)
		if err != nil {
			return nil, err
		}
		for _, ch := range all {
			if ch.IsActive {
				targets = append(targets, ch)
			}
		}
	} else {
		for _, id := range channelIDs {
			ch, err := d.channels.GetByID(ctx, id)
			if err != nil {
				return nil, err
			}
			targets = append(targets, ch)
		}
	}

	results := make([]DeliveryResult, 0, len(targets))
	for _, ch := range targets {
		sender, ok := d.senders[ch.Type]
		if !ok {
			results = append(results, DeliveryResult{
				ChannelID:   ch.ID,
				ChannelName: ch.Name,
				Type:        string(ch.Type),
				Sent:        false,
				Error:       "unsupported channel type",
			})
			continue
		}

		sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := sender.Send(sendCtx, ch, event)
		cancel()

		now := time.Now().UTC()
		var errMsg *string
		res := DeliveryResult{
			ChannelID:   ch.ID,
			ChannelName: ch.Name,
			Type:        string(ch.Type),
			Sent:        err == nil,
		}
		if err != nil {
			s := err.Error()
			errMsg = &s
			res.Error = s
		}
		_ = d.channels.RecordDelivery(ctx, ch.ID, now, errMsg)
		results = append(results, res)
	}

	return results, nil
}

func (d *Dispatcher) handleEvent(ctx context.Context, event domain.NotificationEvent) {
	if event.Target.IsInMaintenance(event.OccurredAt) {
		d.logger.Info("suppressing alert during maintenance window",
			"event", event.Type,
			"target", event.Target.Name,
		)
		return
	}

	channels, err := d.channels.ListActiveForEvent(ctx, event.Type)
	if err != nil {
		d.logger.Error("list active alert channels failed", "event", event.Type, "error", err)
		return
	}

	for _, ch := range channels {
		if !ch.MatchesTarget(event.Target) {
			continue
		}
		sender, ok := d.senders[ch.Type]
		if !ok {
			continue
		}

		sendCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		err := sender.Send(sendCtx, ch, event)
		cancel()

		now := time.Now().UTC()
		var errMsg *string
		if err != nil {
			s := err.Error()
			errMsg = &s
			d.logger.Error("alert delivery failed",
				"channel", ch.Name,
				"type", ch.Type,
				"event", event.Type,
				"error", err,
			)
		} else {
			d.logger.Info("alert delivered",
				"channel", ch.Name,
				"type", ch.Type,
				"event", event.Type,
				"target", event.Target.Name,
			)
		}

		if recErr := d.channels.RecordDelivery(ctx, ch.ID, now, errMsg); recErr != nil {
			d.logger.Error("record alert delivery failed", "channel_id", ch.ID, "error", recErr)
		}
	}
}
