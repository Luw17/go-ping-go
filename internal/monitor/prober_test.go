package monitor

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Luw17/go-ping-go/internal/domain"
)

func TestHTTPProber_SuccessAndUnexpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Custom") != "ping" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	prober := NewHTTPProberWithOptions(true)

	upRes := prober.Probe(context.Background(), domain.Target{
		URL:            srv.URL + "/ok",
		Method:         http.MethodGet,
		ExpectedStatus: http.StatusOK,
		Headers:        map[string]string{"X-Custom": "ping"},
		TimeoutMS:      2000,
	})
	if upRes.Status != domain.TargetStatusUp {
		t.Fatalf("expected status UP, got %s (err=%v)", upRes.Status, upRes.ErrorMessage)
	}
	if upRes.StatusCode == nil || *upRes.StatusCode != http.StatusOK {
		t.Fatalf("expected status code 200, got %v", upRes.StatusCode)
	}
	if upRes.TTFBMS == nil || upRes.TotalMS == nil {
		t.Fatalf("expected latency metrics to be populated")
	}

	downRes := prober.Probe(context.Background(), domain.Target{
		URL:            srv.URL + "/fail",
		Method:         http.MethodGet,
		ExpectedStatus: http.StatusOK,
		Headers:        map[string]string{"X-Custom": "ping"},
		TimeoutMS:      2000,
	})
	if downRes.Status != domain.TargetStatusDown {
		t.Fatalf("expected status DOWN, got %s", downRes.Status)
	}
	if downRes.StatusCode == nil || *downRes.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected status code 503, got %v", downRes.StatusCode)
	}
	if downRes.ErrorMessage == nil || *downRes.ErrorMessage == "" {
		t.Fatalf("expected error message for unexpected status")
	}
}

func TestHTTPProber_KeywordAndDegradedAndTCPAndHeartbeat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(35 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello production status=OK"))
	}))
	defer srv.Close()

	prober := NewHTTPProberWithOptions(true)

	// Keyword present -> UP
	kw := "status=OK"
	res := prober.Probe(context.Background(), domain.Target{
		URL:                srv.URL,
		ExpectedStatus:     200,
		Keyword:            &kw,
		KeywordShouldExist: true,
	})
	if res.Status != domain.TargetStatusUp {
		t.Fatalf("expected UP when keyword present, got %s (%v)", res.Status, res.ErrorMessage)
	}

	// Regex keyword missing -> DOWN
	reKw := `/error_code=[0-9]+/`
	res = prober.Probe(context.Background(), domain.Target{
		URL:                srv.URL,
		ExpectedStatus:     200,
		Keyword:            &reKw,
		KeywordShouldExist: true,
	})
	if res.Status != domain.TargetStatusDown {
		t.Fatalf("expected DOWN when regex keyword missing, got %s", res.Status)
	}

	// Forbidden keyword present -> DOWN
	forbid := "production"
	res = prober.Probe(context.Background(), domain.Target{
		URL:                srv.URL,
		ExpectedStatus:     200,
		Keyword:            &forbid,
		KeywordShouldExist: false,
	})
	if res.Status != domain.TargetStatusDown {
		t.Fatalf("expected DOWN when forbidden keyword present, got %s", res.Status)
	}

	// Degraded latency threshold
	res = prober.Probe(context.Background(), domain.Target{
		URL:            srv.URL + "/slow",
		ExpectedStatus: 200,
		DegradedMS:     20,
	})
	if res.Status != domain.TargetStatusDegraded {
		t.Fatalf("expected DEGRADED for slow response, got %s", res.Status)
	}

	// TCP probe
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	tcpRes := prober.Probe(context.Background(), domain.Target{
		URL:        "tcp://" + ln.Addr().String(),
		TargetType: domain.TargetTypeTCP,
		TimeoutMS:  2000,
	})
	if tcpRes.Status != domain.TargetStatusUp {
		t.Fatalf("expected TCP UP, got %s (%v)", tcpRes.Status, tcpRes.ErrorMessage)
	}

	// Heartbeat missed vs healthy
	old := time.Now().UTC().Add(-5 * time.Minute)
	hbDown := prober.Probe(context.Background(), domain.Target{
		TargetType:       domain.TargetTypeHeartbeat,
		CheckIntervalSec: 60,
		LastCheckedAt:    &old,
	})
	if hbDown.Status != domain.TargetStatusDown {
		t.Fatalf("expected heartbeat DOWN when missed, got %s", hbDown.Status)
	}

	recent := time.Now().UTC().Add(-10 * time.Second)
	hbUp := prober.Probe(context.Background(), domain.Target{
		TargetType:       domain.TargetTypeHeartbeat,
		CheckIntervalSec: 60,
		LastCheckedAt:    &recent,
	})
	if hbUp.Status != domain.TargetStatusUp {
		t.Fatalf("expected heartbeat UP when fresh, got %s", hbUp.Status)
	}

	// Default prober must block loopback SSRF
	strictProber := NewHTTPProber()
	blockedRes := strictProber.Probe(context.Background(), domain.Target{
		URL:            srv.URL,
		ExpectedStatus: 200,
	})
	if blockedRes.Status != domain.TargetStatusDown {
		t.Fatalf("expected strict prober to block loopback HTTP target, got %s", blockedRes.Status)
	}
}
