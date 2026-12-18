package auditor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEngine_HealthyAndBrokenPagesAndRegressions(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
	<title>Go Ping Go — Monitor de Uptime e SEO</title>
	<meta name="description" content="Monitor leve e self-hosted de disponibilidade, seguranca e SEO tecnico em producao feito em Go.">
	<link rel="canonical" href="https://example.com/ok">
	<meta property="og:title" content="Go Ping Go">
	<meta property="og:description" content="Monitor leve">
	<meta property="og:image" content="/og.png">
	<meta name="twitter:card" content="summary_large_image">
</head>
<body>ok</body>
</html>`))
	})
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html>
<head>
	<meta name="robots" content="noindex, nofollow">
	<meta property="og:image" content="/missing.png">
</head>
<body>oops</body>
</html>`))
	})
	mux.HandleFunc("/og.png", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/missing.png", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("User-agent: *\nAllow: /\n"))
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<urlset></urlset>"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	engine := NewEngine()

	good, err := engine.Run(context.Background(), srv.URL+"/ok", nil)
	if err != nil {
		t.Fatalf("run good audit: %v", err)
	}
	if good.SecurityScore != 100 {
		t.Fatalf("expected security score 100, got %d (findings=%+v)", good.SecurityScore, good.Findings)
	}
	if good.SEOScore != 100 {
		t.Fatalf("expected seo score 100, got %d (findings=%+v)", good.SEOScore, good.Findings)
	}
	if good.SEO.HasNoIndex {
		t.Fatalf("expected HasNoIndex=false")
	}
	if good.SEO.OGImageOK == nil || !*good.SEO.OGImageOK {
		t.Fatalf("expected OGImageOK=true")
	}

	bad, err := engine.Run(context.Background(), srv.URL+"/broken", nil)
	if err != nil {
		t.Fatalf("run broken audit: %v", err)
	}
	if !bad.SEO.HasNoIndex {
		t.Fatalf("expected HasNoIndex=true on broken page")
	}
	if bad.SEO.OGImageOK == nil || *bad.SEO.OGImageOK {
		t.Fatalf("expected OGImageOK=false on broken page")
	}
	if bad.HealthScore >= good.HealthScore {
		t.Fatalf("expected broken health score (%d) < good (%d)", bad.HealthScore, good.HealthScore)
	}

	regs := DetectRegressions(good, bad)
	if len(regs) == 0 {
		t.Fatalf("expected regressions to be detected")
	}

	foundNoIndex := false
	foundOG := false
	for _, r := range regs {
		if r.Code == "reg_noindex_added" {
			foundNoIndex = true
		}
		if r.Code == "reg_og_image_broken" {
			foundOG = true
		}
	}
	if !foundNoIndex || !foundOG {
		t.Fatalf("expected reg_noindex_added and reg_og_image_broken, got %+v", regs)
	}
}
