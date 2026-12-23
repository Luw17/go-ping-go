package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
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
			return "error: " + sanitizeMCPError(err), true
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
			return "error: " + sanitizeMCPError(err), true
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
			return "error: " + sanitizeMCPError(err), true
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
			return "error: invalid arguments", true
		}
		name := strings.TrimSpace(args.Name)
		rawURL := strings.TrimSpace(args.URL)
		if name == "" {
			return "error: name is required", true
		}
		tt := domain.TargetType(strings.ToLower(strings.TrimSpace(args.TargetType)))
		if tt == "" {
			tt = domain.TargetTypeHTTP
		}
		switch tt {
		case domain.TargetTypeHTTP:
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return "error: url must be a valid http or https URL", true
			}
		case domain.TargetTypeTCP:
			hostPort := rawURL
			if strings.Contains(hostPort, "://") {
				if u, err := url.Parse(hostPort); err == nil && u.Host != "" {
					hostPort = u.Host
				}
			}
			host, portStr, err := net.SplitHostPort(hostPort)
			port, pErr := strconv.Atoi(portStr)
			if err != nil || strings.TrimSpace(host) == "" || pErr != nil || port < 1 || port > 65535 {
				return "error: url for tcp target must be host:port with port 1..65535", true
			}
		case domain.TargetTypeDNS:
			if rawURL == "" {
				return "error: url for dns target must be a hostname", true
			}
		case domain.TargetTypeHeartbeat:
			if rawURL == "" {
				rawURL = "heartbeat://job"
			}
		default:
			return "error: target_type must be one of: http, tcp, dns, heartbeat", true
		}
		if args.DegradedMS < 0 {
			return "error: degraded_ms must be >= 0", true
		}
		interval := args.CheckIntervalSec
		if interval == 0 {
			interval = 60
		} else if interval < 10 || interval > 86400 {
			return "error: check_interval_sec must be between 10 and 86400", true
		}
		var kw *string
		if s := strings.TrimSpace(args.Keyword); s != "" {
			kw = &s
		}
		var hbToken *string
		if tt == domain.TargetTypeHeartbeat {
			tok := generateMCPToken(12)
			hbToken = &tok
		}
		tags := normalizeMCPTags(args.Tags)
		created, err := s.deps.Targets.Create(ctx, domain.CreateTargetInput{
			Name:               name,
			URL:                rawURL,
			TargetType:         tt,
			Method:             http.MethodGet,
			ExpectedStatus:     http.StatusOK,
			Headers:            map[string]string{},
			TimeoutMS:          10000,
			DegradedMS:         args.DegradedMS,
			Keyword:            kw,
			KeywordShouldExist: true,
			HeartbeatToken:     hbToken,
			Tags:               tags,
			CheckIntervalSec:   interval,
			RetryCount:         2,
			RetryDelaySec:      5,
			AuditEnabled:       tt == domain.TargetTypeHTTP,
			AuditIntervalHours: 24,
			IsActive:           true,
			IsPublic:           args.IsPublic,
		})
		if err != nil {
			return "error: " + sanitizeMCPError(err), true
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
			return "error: " + sanitizeMCPError(err), true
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
				return "error: " + sanitizeMCPError(err), true
			}
			if target.TargetType != domain.TargetTypeHTTP {
				return "error: audits are only supported for http targets", true
			}
			audit, err := s.deps.AuditRunner.RunForTarget(ctx, target, domain.AuditTriggerManual)
			if err != nil {
				return "error: audit execution failed", true
			}
			return mustMarshal(audit), false
		}
		if strings.TrimSpace(args.URL) != "" {
			rep, err := s.deps.AuditEngine.Run(ctx, strings.TrimSpace(args.URL), nil)
			if err != nil {
				return "error: audit execution failed: " + err.Error(), true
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
			return "error: " + sanitizeMCPError(err), true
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

func sanitizeMCPError(err error) string {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return "resource not found"
	case errors.Is(err, domain.ErrConflict):
		return "resource already exists"
	case errors.Is(err, domain.ErrInvalidInput):
		return "invalid input"
	default:
		return "internal error"
	}
}

func generateMCPToken(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("hb%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func normalizeMCPTags(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, t := range raw {
		s := strings.ToLower(strings.TrimSpace(t))
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
