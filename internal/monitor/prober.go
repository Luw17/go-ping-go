package monitor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
	"github.com/Luw17/go-ping-go/internal/netguard"
)

const (
	defaultUserAgent = "GoPingGo/2.0 (+https://github.com/Luw17/go-ping-go)"
	maxProbeBodyRead = 1 << 20 // 1 MiB cap to keep memory usage predictable
)

// ProbeResult captures the outcome of a single uptime probe attempt.
type ProbeResult struct {
	Status       domain.TargetStatus
	StatusCode   *int
	TTFBMS       *int
	TotalMS      *int
	TLSExpiresAt *time.Time
	ErrorMessage *string
	CheckedAt    time.Time
}

// Prober executes uptime probes against a target.
type Prober interface {
	Probe(ctx context.Context, target domain.Target) ProbeResult
}

// HTTPProber is a lightweight stdlib multi-protocol Prober (HTTP, TCP, DNS, Heartbeat).
type HTTPProber struct {
	transport    *http.Transport
	allowPrivate bool
}

func NewHTTPProber() *HTTPProber {
	return NewHTTPProberWithOptions(false)
}

func NewHTTPProberWithOptions(allowPrivate bool) *HTTPProber {
	return &HTTPProber{
		allowPrivate: allowPrivate,
		transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           netguard.NewDialContext(10*time.Second, 30*time.Second, allowPrivate),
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
	switch target.TargetType {
	case domain.TargetTypeTCP:
		return p.probeTCP(ctx, target)
	case domain.TargetTypeDNS:
		return p.probeDNS(ctx, target)
	case domain.TargetTypeHeartbeat:
		return p.probeHeartbeat(target)
	default:
		return p.probeHTTP(ctx, target)
	}
}

func (p *HTTPProber) probeHTTP(ctx context.Context, target domain.Target) ProbeResult {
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

	var ttfbNS atomic.Int64
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfbNS.CompareAndSwap(0, time.Since(start).Nanoseconds())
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

	var bodyStr string
	needKeyword := target.Keyword != nil && strings.TrimSpace(*target.Keyword) != ""
	if needKeyword {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyRead))
		bodyStr = string(b)
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyRead))
	}

	totalMS := int(time.Since(start).Milliseconds())
	ttfb := time.Duration(ttfbNS.Load())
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

	if resp.StatusCode != expected {
		res.Status = domain.TargetStatusDown
		msg := fmt.Sprintf("unexpected HTTP status %d (expected %d)", resp.StatusCode, expected)
		res.ErrorMessage = &msg
		return res
	}

	if needKeyword {
		if kwErr := matchKeyword(bodyStr, *target.Keyword, target.KeywordShouldExist); kwErr != "" {
			res.Status = domain.TargetStatusDown
			res.ErrorMessage = &kwErr
			return res
		}
	}

	if target.DegradedMS > 0 && totalMS >= target.DegradedMS {
		res.Status = domain.TargetStatusDegraded
		msg := fmt.Sprintf("high latency: %dms (threshold %dms)", totalMS, target.DegradedMS)
		res.ErrorMessage = &msg
		return res
	}

	res.Status = domain.TargetStatusUp
	return res
}

func (p *HTTPProber) probeTCP(ctx context.Context, target domain.Target) ProbeResult {
	checkedAt := time.Now().UTC()
	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	addr := normalizeTCPAddr(target.URL)
	start := time.Now()
	dialFn := netguard.NewDialContext(timeout, 0, p.allowPrivate)
	conn, err := dialFn(ctx, "tcp", addr)
	totalMS := int(time.Since(start).Milliseconds())

	if err != nil {
		msg := fmt.Sprintf("tcp dial %s failed: %v", addr, err)
		return ProbeResult{
			Status:       domain.TargetStatusDown,
			TotalMS:      &totalMS,
			ErrorMessage: &msg,
			CheckedAt:    checkedAt,
		}
	}
	_ = conn.Close()

	res := ProbeResult{
		TotalMS:   &totalMS,
		CheckedAt: checkedAt,
		Status:    domain.TargetStatusUp,
	}
	if target.DegradedMS > 0 && totalMS >= target.DegradedMS {
		res.Status = domain.TargetStatusDegraded
		msg := fmt.Sprintf("high tcp latency: %dms (threshold %dms)", totalMS, target.DegradedMS)
		res.ErrorMessage = &msg
	}
	return res
}

func (p *HTTPProber) probeDNS(ctx context.Context, target domain.Target) ProbeResult {
	checkedAt := time.Now().UTC()
	timeout := time.Duration(target.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host := normalizeDNSHost(target.URL)
	start := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(probeCtx, host)
	totalMS := int(time.Since(start).Milliseconds())

	if err != nil || len(addrs) == 0 {
		msg := fmt.Sprintf("dns lookup %s failed: %v", host, err)
		return ProbeResult{
			Status:       domain.TargetStatusDown,
			TotalMS:      &totalMS,
			ErrorMessage: &msg,
			CheckedAt:    checkedAt,
		}
	}

	res := ProbeResult{
		TotalMS:   &totalMS,
		CheckedAt: checkedAt,
		Status:    domain.TargetStatusUp,
	}

	if target.Keyword != nil && strings.TrimSpace(*target.Keyword) != "" {
		joined := strings.Join(addrs, "\n")
		if kwErr := matchKeyword(joined, *target.Keyword, target.KeywordShouldExist); kwErr != "" {
			res.Status = domain.TargetStatusDown
			res.ErrorMessage = &kwErr
			return res
		}
	}

	if target.DegradedMS > 0 && totalMS >= target.DegradedMS {
		res.Status = domain.TargetStatusDegraded
		msg := fmt.Sprintf("high dns latency: %dms (threshold %dms)", totalMS, target.DegradedMS)
		res.ErrorMessage = &msg
	}
	return res
}

func (p *HTTPProber) probeHeartbeat(target domain.Target) ProbeResult {
	now := time.Now().UTC()
	interval := target.CheckIntervalSec
	if interval < 10 {
		interval = 60
	}
	maxAge := time.Duration(interval) * time.Second

	if target.LastCheckedAt == nil || now.Sub(*target.LastCheckedAt) > maxAge {
		msg := fmt.Sprintf("heartbeat missed (expected every %ds)", interval)
		return ProbeResult{
			Status:       domain.TargetStatusDown,
			ErrorMessage: &msg,
			CheckedAt:    now,
		}
	}

	return ProbeResult{
		Status:    domain.TargetStatusUp,
		CheckedAt: now,
	}
}

// matchKeyword checks whether body matches keyword (literal substring or /regex/ pattern).
// Returns empty string on pass, or an error message on failure.
func matchKeyword(body, rawKeyword string, shouldExist bool) string {
	kw := strings.TrimSpace(rawKeyword)
	if kw == "" {
		return ""
	}

	var found bool
	if len(kw) >= 2 && strings.HasPrefix(kw, "/") && strings.HasSuffix(kw, "/") {
		pattern := kw[1 : len(kw)-1]
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Sprintf("invalid keyword regex %q: %v", kw, err)
		}
		found = re.MatchString(body)
	} else {
		found = strings.Contains(body, kw)
	}

	if shouldExist && !found {
		return fmt.Sprintf("expected keyword %q not found in response", kw)
	}
	if !shouldExist && found {
		return fmt.Sprintf("forbidden keyword %q found in response", kw)
	}
	return ""
}

func normalizeTCPAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return s
}

func normalizeDNSHost(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		return host
	}
	return strings.TrimSuffix(s, "/")
}
