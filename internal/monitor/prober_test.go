package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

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

	prober := NewHTTPProber()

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
