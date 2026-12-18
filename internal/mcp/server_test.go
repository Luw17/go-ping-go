package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Luw17/go-ping-go/internal/domain"
)

type stubTargetRepo struct {
	domain.TargetRepository
	targets []domain.Target
}

func (r *stubTargetRepo) List(_ context.Context) ([]domain.Target, error) {
	return r.targets, nil
}

type stubIncidentRepo struct {
	domain.IncidentRepository
	incidents []domain.Incident
}

func (r *stubIncidentRepo) ListRecent(_ context.Context, _ int) ([]domain.Incident, error) {
	return r.incidents, nil
}

func TestMCPServer_InitializeListAndSummary(t *testing.T) {
	score := int16(95)
	srv := NewServer(Dependencies{
		Targets: &stubTargetRepo{
			targets: []domain.Target{
				{ID: "t1", Name: "CMS", URL: "https://cms.luw17.online", CurrentStatus: domain.TargetStatusUp, LastAuditScore: &score, Tags: []string{"prod"}},
			},
		},
		Incidents: &stubIncidentRepo{},
		Version:   "2.0.0",
	})

	call := func(body string) rpcResponse {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp rpcResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode rpc: %v", err)
		}
		return resp
	}

	initResp := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}

	listResp := call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}

	sumResp := call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status_summary","arguments":{}}}`)
	if sumResp.Error != nil {
		t.Fatalf("tools/call error: %+v", sumResp.Error)
	}
	raw, _ := json.Marshal(sumResp.Result)
	if !strings.Contains(string(raw), `\"total_targets\": 1`) || !strings.Contains(string(raw), `\"avg_health_score\": 95`) {
		t.Fatalf("unexpected summary payload: %s", string(raw))
	}
}
