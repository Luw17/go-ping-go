package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/auditor"
	"github.com/Luw17/go-ping-go/internal/domain"
)

// AuditRunner triggers an on-demand audit for a persisted target.
type AuditRunner interface {
	RunForTarget(ctx context.Context, target domain.Target, trigger domain.AuditTrigger) (domain.Audit, error)
}

// Dependencies groups repositories and engines exposed over MCP.
type Dependencies struct {
	Targets     domain.TargetRepository
	Checks      domain.CheckRepository
	Incidents   domain.IncidentRepository
	Audits      domain.AuditRepository
	AuditRunner AuditRunner
	AuditEngine *auditor.Engine
	Version     string
}

// Server exposes Go Ping Go capabilities over Streamable HTTP MCP (JSON-RPC 2.0).
type Server struct {
	deps Dependencies
}

func NewServer(deps Dependencies) *Server {
	if deps.Version == "" {
		deps.Version = "2.0.0"
	}
	if deps.AuditEngine == nil {
		deps.AuditEngine = auditor.NewEngine()
	}
	return &Server{deps: deps}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServeHTTP handles POST /mcp JSON-RPC 2.0 requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		})
		return
	}

	// JSON-RPC notifications have no ID and expect 202 Accepted.
	if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "go-ping-go",
					"version": s.deps.Version,
				},
			},
		})
	case "ping":
		writeRPC(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "tools/list":
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolDefinitions()},
		})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeRPC(w, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			})
			return
		}
		result, isErr := s.callTool(r.Context(), params.Name, params.Arguments)
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": result},
				},
				"isError": isErr,
			},
		})
	default:
		writeRPC(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		})
	}
}

func (s *Server) toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "get_status_summary",
			Description: "Get an overall health summary of all monitored targets, open incidents, and average Health Score.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "list_targets",
			Description: "List all monitored targets with their status, type, tags, SSL expiry, and latest Health Score.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tag": map[string]any{"type": "string", "description": "Optional tag filter"},
				},
			},
		},
		{
			Name:        "get_target",
			Description: "Get detailed information, 24h uptime summary, and recent checks for a specific target ID.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id": map[string]any{"type": "string", "description": "Target UUID"},
				},
			},
		},
		{
			Name:        "create_target",
			Description: "Create a new monitored target (http, tcp, dns, or heartbeat).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name", "url"},
				"properties": map[string]any{
					"name":               map[string]any{"type": "string"},
					"url":                map[string]any{"type": "string"},
					"target_type":        map[string]any{"type": "string", "enum": []string{"http", "tcp", "dns", "heartbeat"}},
					"check_interval_sec": map[string]any{"type": "integer"},
					"degraded_ms":        map[string]any{"type": "integer"},
					"keyword":            map[string]any{"type": "string"},
					"tags":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"is_public":          map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        "list_incidents",
			Description: "List recent uptime incidents across all targets or filtered by target_id.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_id": map[string]any{"type": "string"},
					"limit":     map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "run_audit",
			Description: "Run an immediate technical, security, and SEO audit on a monitored target_id or any ad-hoc URL.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target_id": map[string]any{"type": "string", "description": "Existing target UUID to audit and persist"},
					"url":       map[string]any{"type": "string", "description": "Ad-hoc URL to audit without saving"},
				},
			},
		},
		{
			Name:        "list_audits",
			Description: "List recent audit reports for a specific target ID.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"target_id"},
				"properties": map[string]any{
					"target_id": map[string]any{"type": "string"},
					"limit":     map[string]any{"type": "integer"},
				},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	switch name {
	case "get_status_summary":
		targets, err := s.deps.Targets.List(ctx)
		if err != nil {
			return "error: " + err.Error(), true
		}
		var up, degraded, down, unknown, scoreCount, scoreSum int
		for _, t := range targets {
			switch t.CurrentStatus {
			case domain.TargetStatusUp:
				up++
			case domain.TargetStatusDegraded:
				degraded++
			case domain.TargetStatusDown:
				down++
			default:
				unknown++
			}
			if t.LastAuditScore != nil {
				scoreSum += int(*t.LastAuditScore)
				scoreCount++
			}
		}
		openInc := 0
		if s.deps.Incidents != nil {
			if incs, err := s.deps.Incidents.ListRecent(ctx, 100); err == nil {
				for _, inc := range incs {
					if inc.Status == domain.IncidentStatusOpen {
						openInc++
					}
				}
			}
		}
		var avgScore any
		if scoreCount > 0 {
			avgScore = scoreSum / scoreCount
		}
		return mustMarshal(map[string]any{
			"total_targets":    len(targets),
			"up":               up,
			"degraded":         degraded,
			"down":             down,
			"unknown":          unknown,
			"open_incidents":   openInc,
			"avg_health_score": avgScore,
		}), false

	case "list_targets":
		var args struct {
			Tag string `json:"tag"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		targets, err := s.deps.Targets.List(ctx)
		if err != nil {
			return "error: " + err.Error(), true
		}
		tag := strings.ToLower(strings.TrimSpace(args.Tag))
		if tag != "" {
			filtered := make([]domain.Target, 0)
			for _, t := range targets {
				for _, tg := range t.Tags {
					if tg == tag {
						filtered = append(filtered, t)
						break
					}
				}
			}
			targets = filtered
		}
		return mustMarshal(targets), false

	case "get_target":
		var args struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.ID == "" {
			return "error: id is required", true
		}
		target, err := s.deps.Targets.GetByID(ctx, args.ID)
		if err != nil {
			return "error: " + err.Error(), true
		}
		out := map[string]any{"target": target}
		if s.deps.Checks != nil {
			if sum, err := s.deps.Checks.SummaryByTarget(ctx, target.ID, time.Now().UTC().Add(-24*time.Hour), 24); err == nil {
				out["uptime_24h"] = sum
			}
			if checks, err := s.deps.Checks.ListByTarget(ctx, target.ID, 10); err == nil {
				out["recent_checks"] = checks
			}
		}
		return mustMarshal(out), false

	case "create_target":
		var args struct {
			Name             string   `json:"name"`
			URL              string   `json:"url"`
			TargetType       string   `json:"target_type"`
			CheckIntervalSec int      `json:"check_interval_sec"`
			DegradedMS       int      `json:"degraded_ms"`
			Keyword          string   `json:"keyword"`
			Tags             []string `json:"tags"`
			IsPublic         bool     `json:"is_public"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid arguments: " + err.Error(), true
		}
		if strings.TrimSpace(args.Name) == "" || strings.TrimSpace(args.URL) == "" {
			return "error: name and url are required", true
		}
		tt := domain.TargetType(strings.ToLower(strings.TrimSpace(args.TargetType)))
		if tt == "" {
			tt = domain.TargetTypeHTTP
		}
		interval := args.CheckIntervalSec
		if interval < 10 {
			interval = 60
		}
		var kw *string
		if s := strings.TrimSpace(args.Keyword); s != "" {
			kw = &s
		}
		created, err := s.deps.Targets.Create(ctx, domain.CreateTargetInput{
			Name:               strings.TrimSpace(args.Name),
			URL:                strings.TrimSpace(args.URL),
			TargetType:         tt,
			Method:             http.MethodGet,
			ExpectedStatus:     http.StatusOK,
			Headers:            map[string]string{},
			TimeoutMS:          10000,
			DegradedMS:         args.DegradedMS,
			Keyword:            kw,
			KeywordShouldExist: true,
			Tags:               args.Tags,
			CheckIntervalSec:   interval,
			RetryCount:         2,
			RetryDelaySec:      5,
			AuditEnabled:       tt == domain.TargetTypeHTTP,
			AuditIntervalHours: 24,
			IsActive:           true,
			IsPublic:           args.IsPublic,
		})
		if err != nil {
			return "error: " + err.Error(), true
		}
		return mustMarshal(created), false

	case "list_incidents":
		var args struct {
			TargetID string `json:"target_id"`
			Limit    int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if args.Limit <= 0 {
			args.Limit = 20
		}
		var (
			incidents []domain.Incident
			err       error
		)
		if args.TargetID != "" {
			incidents, err = s.deps.Incidents.ListByTarget(ctx, args.TargetID, args.Limit)
		} else {
			incidents, err = s.deps.Incidents.ListRecent(ctx, args.Limit)
		}
		if err != nil {
			return "error: " + err.Error(), true
		}
		return mustMarshal(incidents), false

	case "run_audit":
		var args struct {
			TargetID string `json:"target_id"`
			URL      string `json:"url"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if args.TargetID != "" {
			if s.deps.AuditRunner == nil {
				return "error: audit runner not configured", true
			}
			target, err := s.deps.Targets.GetByID(ctx, args.TargetID)
			if err != nil {
				return "error: " + err.Error(), true
			}
			audit, err := s.deps.AuditRunner.RunForTarget(ctx, target, domain.AuditTriggerManual)
			if err != nil {
				return "error: " + err.Error(), true
			}
			return mustMarshal(audit), false
		}
		if strings.TrimSpace(args.URL) != "" {
			rep, err := s.deps.AuditEngine.Run(ctx, strings.TrimSpace(args.URL), nil)
			if err != nil {
				return "error: " + err.Error(), true
			}
			return mustMarshal(rep), false
		}
		return "error: provide either target_id or url", true

	case "list_audits":
		var args struct {
			TargetID string `json:"target_id"`
			Limit    int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.TargetID == "" {
			return "error: target_id is required", true
		}
		if args.Limit <= 0 {
			args.Limit = 10
		}
		audits, err := s.deps.Audits.ListByTarget(ctx, args.TargetID, args.Limit)
		if err != nil {
			return "error: " + err.Error(), true
		}
		return mustMarshal(audits), false

	default:
		return fmt.Sprintf("error: unknown tool %q", name), true
	}
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func mustMarshal(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(b)
}
