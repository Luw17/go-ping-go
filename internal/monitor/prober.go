package monitor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

const (
	defaultUserAgent = "GoPingGo/1.0 (+https://github.com/Luw17/go-ping-go)"
	maxProbeBodyRead = 1 << 20 // 1 MiB cap to keep memory usage predictable
)

// ProbeResult captures the outcome of a single HTTP/TLS probe attempt.
type ProbeResult struct {
	Status       domain.TargetStatus
	StatusCode   *int
	TTFBMS       *int
	TotalMS      *int
	TLSExpiresAt *time.Time
	ErrorMessage *string
	CheckedAt    time.Time
}

// Prober executes HTTP/TLS uptime probes against a target.
type Prober interface {
	Probe(ctx context.Context, target domain.Target) ProbeResult
}

// HTTPProber is a lightweight net/http-based Prober.
type HTTPProber struct {
	transport *http.Transport
}

func NewHTTPProber() *HTTPProber {
	return &HTTPProber{
		transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   10,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func (p *HTTPProber) Probe(ctx context.Context, target domain.Target) ProbeResult {
	checkedAt := time.Now().UTC()

	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	method := target.Method
	if method == "" {
		method = http.MethodGet
	}

	var ttfb time.Duration
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			if ttfb == 0 {
				ttfb = time.Since(start)
			}
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(probeCtx, trace), method, target.URL, nil)
	if err != nil {
		msg := fmt.Sprintf("invalid request: %v", err)
		return ProbeResult{
			Status:       domain.TargetStatusDown,
			ErrorMessage: &msg,
			CheckedAt:    checkedAt,
		}
	}

	req.Header.Set("User-Agent", defaultUserAgent)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{
		Transport: p.transport,
		Timeout:   timeout,
	}

	resp, err := client.Do(req)
	if err != nil {
		totalMS := int(time.Since(start).Milliseconds())
		msg := err.Error()
		return ProbeResult{
			Status:       domain.TargetStatusDown,
			TotalMS:      &totalMS,
			ErrorMessage: &msg,
			CheckedAt:    checkedAt,
		}
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyRead))
	totalMS := int(time.Since(start).Milliseconds())

	if ttfb == 0 {
		ttfb = time.Since(start)
	}
	ttfbMS := int(ttfb.Milliseconds())
	code := resp.StatusCode

	var tlsExpiresAt *time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		exp := resp.TLS.PeerCertificates[0].NotAfter.UTC()
		tlsExpiresAt = &exp
	}

	res := ProbeResult{
		StatusCode:   &code,
		TTFBMS:       &ttfbMS,
		TotalMS:      &totalMS,
		TLSExpiresAt: tlsExpiresAt,
		CheckedAt:    checkedAt,
	}

	expected := target.ExpectedStatus
	if expected <= 0 {
		expected = http.StatusOK
	}

	if resp.StatusCode == expected {
		res.Status = domain.TargetStatusUp
	} else {
		res.Status = domain.TargetStatusDown
		msg := fmt.Sprintf("unexpected HTTP status %d (expected %d)", resp.StatusCode, expected)
		res.ErrorMessage = &msg
	}

	return res
}
