package auditor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEngine_HealthyAndBrokenPagesAndRegressions(t *testing.T) {
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="pt-BR">
<head>
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<link rel="icon" href="/favicon.svg">
	<title>Go Ping Go — Monitor de Uptime e SEO</title>
	<meta name="description" content="Monitor leve e self-hosted de disponibilidade, seguranca e SEO tecnico em producao feito em Go.">
	<link rel="canonical" href="https://example.com/ok">
	<meta property="og:title" content="Go Ping Go">
	<meta property="og:description" content="Monitor leve">
	<meta property="og:image" content="/og.png">
	<meta name="twitter:card" content="summary_large_image">
	<script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication","name":"Go Ping Go"}</script>
</head>
<body><h1>Go Ping Go</h1></body>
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
	mux.HandleFunc("/blog/post-1", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Post 1</title></head><body>ok</body></html>`))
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
		_, _ = w.Write([]byte("<urlset><url><loc>" + srvURL + "/blog/post-1</loc></url></urlset>"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	engine := NewEngineWithOptions(true)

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
	if good.SEO.HasNoIndex || good.SEO.HTMLLang != "pt-BR" || !good.SEO.HasViewport || !good.SEO.HasFavicon || good.SEO.H1Count != 1 || !good.SEO.HasJSONLD {
		t.Fatalf("unexpected SEO fields: %+v", good.SEO)
	}
	if len(good.SEO.SitemapSample) != 1 || !good.SEO.SitemapSample[0].OK {
		t.Fatalf("expected 1 OK sitemap sample, got %+v", good.SEO.SitemapSample)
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

	diff := CompareReports(good, bad)
	if diff.HealthDelta >= 0 || len(diff.AddedFindings) == 0 || len(diff.Regressions) == 0 {
		t.Fatalf("expected negative health delta and added findings/regressions, got %+v", diff)
	}

	mixed, mixedFindings := detectMixedContent(true, `<img src="http://insecure.example.com/a.png">`)
	if len(mixed) != 1 || len(mixedFindings) != 1 {
		t.Fatalf("expected mixed content finding, got urls=%v findings=%v", mixed, mixedFindings)
	}

	// Default engine must block private/loopback SSRF targets
	strictEngine := NewEngine()
	if _, err := strictEngine.Run(context.Background(), srv.URL+"/ok", nil); err == nil {
		t.Fatalf("expected strict engine to block loopback SSRF target")
	}

	// CompareReports must distinguish multiple findings sharing the same Code
	baseRep := Report{Findings: []Finding{{Code: "seo_sitemap_broken_url", Message: "URL A broken"}}}
	currRep := Report{Findings: []Finding{
		{Code: "seo_sitemap_broken_url", Message: "URL A broken"},
		{Code: "seo_sitemap_broken_url", Message: "URL B broken"},
	}}
	dupDiff := CompareReports(baseRep, currRep)
	if len(dupDiff.AddedFindings) != 1 || dupDiff.AddedFindings[0].Message != "URL B broken" {
		t.Fatalf("expected 1 added duplicate-code finding, got %+v", dupDiff.AddedFindings)
	}
}
