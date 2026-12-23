package auditor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Luw17/go-ping-go/internal/netguard"
)

const (
	defaultAuditUserAgent = "GoPingGo-Auditor/1.0 (+https://github.com/Luw17/go-ping-go)"
	maxAuditHTMLBytes     = 2 << 20 // 2 MiB HTML cap
	maxAuditRedirects     = 10
)

// Engine executes decoupled technical, security, and SEO audits against any URL.
type Engine struct {
	transport *http.Transport
	timeout   time.Duration
}

func NewEngine() *Engine {
	return NewEngineWithOptions(false)
}

func NewEngineWithOptions(allowPrivate bool) *Engine {
	return &Engine{
		timeout: 20 * time.Second,
		transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         netguard.NewDialContext(10*time.Second, 30*time.Second, allowPrivate),
			MaxIdleConns:        50,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// RunOptions configures optional audit behaviors.
type RunOptions struct {
	Headers       map[string]string
	SitemapSample int
}

// Run audits targetURL with default options (sitemap sample up to 5 URLs).
func (e *Engine) Run(ctx context.Context, targetURL string, headers map[string]string) (Report, error) {
	return e.RunWithOptions(ctx, targetURL, RunOptions{
		Headers:       headers,
		SitemapSample: 5,
	})
}

// RunWithOptions audits targetURL with custom options and returns a complete structured Report.
func (e *Engine) RunWithOptions(ctx context.Context, targetURL string, opts RunOptions) (Report, error) {
	headers := opts.Headers
	start := time.Now()
	auditCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	var redirects []RedirectHop
	client := &http.Client{
		Transport: e.transport,
		Timeout:   e.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxAuditRedirects {
				return fmt.Errorf("too many redirects (max %d)", maxAuditRedirects)
			}
			prev := via[len(via)-1]
			status := 0
			loc := ""
			if req.Response != nil {
				status = req.Response.StatusCode
				loc = req.Response.Header.Get("Location")
			}
			redirects = append(redirects, RedirectHop{
				URL:        prev.URL.String(),
				StatusCode: status,
				Location:   loc,
			})
			return nil
		},
	}

	req, err := http.NewRequestWithContext(auditCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return Report{}, fmt.Errorf("invalid target url: %w", err)
	}
	req.Header.Set("User-Agent", defaultAuditUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return Report{}, fmt.Errorf("fetch target url: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAuditHTMLBytes))
	if err != nil {
		return Report{}, fmt.Errorf("read response body: %w", err)
	}

	finalURL := resp.Request.URL.String()
	usesHTTPS := strings.EqualFold(resp.Request.URL.Scheme, "https")
	totalMS := int(time.Since(start).Milliseconds())

	if redirects == nil {
		redirects = []RedirectHop{}
	}

	netRep := NetworkReport{
		InitialURL: targetURL,
		FinalURL:   finalURL,
		StatusCode: resp.StatusCode,
		UsesHTTPS:  usesHTTPS,
		Redirects:  redirects,
		TotalMS:    totalMS,
	}

	var findings []Finding

	if resp.StatusCode >= 400 {
		findings = append(findings, Finding{
			Code:     "net_http_error",
			Pillar:   PillarNetwork,
			Severity: SeverityCritical,
			Message:  fmt.Sprintf("Resposta HTTP %d na URL final", resp.StatusCode),
		})
	}
	if !usesHTTPS {
		findings = append(findings, Finding{
			Code:     "net_no_https",
			Pillar:   PillarNetwork,
			Severity: SeverityCritical,
			Message:  "Site não utiliza HTTPS na URL final",
		})
	}
	if len(redirects) > 3 {
		findings = append(findings, Finding{
			Code:     "net_too_many_redirects",
			Pillar:   PillarNetwork,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("Cadeia de redirecionamentos longa (%d hops)", len(redirects)),
		})
	}

	if resp.TLS != nil {
		netRep.TLSVersion = tlsVersionName(resp.TLS.Version)
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			exp := cert.NotAfter.UTC()
			days := int(time.Until(exp).Hours() / 24)
			netRep.TLSIssuer = cert.Issuer.CommonName
			netRep.TLSExpiresAt = &exp
			netRep.TLSDaysRemaining = &days

			if days <= 0 {
				findings = append(findings, Finding{
					Code:     "net_tls_expired",
					Pillar:   PillarNetwork,
					Severity: SeverityCritical,
					Message:  "Certificado SSL/TLS expirado",
				})
			} else if days <= 14 {
				findings = append(findings, Finding{
					Code:     "net_tls_expiring_soon",
					Pillar:   PillarNetwork,
					Severity: SeverityWarning,
					Message:  fmt.Sprintf("Certificado SSL/TLS expira em %d dias", days),
				})
			}
		}
	}

	secRep, secFindings := analyzeSecurity(resp.Header)
	findings = append(findings, secFindings...)

	bodyStr := string(bodyBytes)
	mixedURLs, mixedFindings := detectMixedContent(usesHTTPS, bodyStr)
	secRep.MixedContentCount = len(mixedURLs)
	secRep.MixedContentURLs = mixedURLs
	findings = append(findings, mixedFindings...)

	// Plain HTTP client for sub-requests (og:image, robots.txt, sitemap.xml)
	subClient := &http.Client{
		Transport: e.transport,
		Timeout:   8 * time.Second,
	}
	seoRep, seoFindings := analyzeSEO(auditCtx, subClient, finalURL, resp.Header, bodyStr, opts.SitemapSample)
	findings = append(findings, seoFindings...)

	if findings == nil {
		findings = []Finding{}
	}

	health, netScore, secScore, seoScore := computeScores(findings)

	return Report{
		AuditedAt:     time.Now().UTC(),
		DurationMS:    int(time.Since(start).Milliseconds()),
		HealthScore:   health,
		NetworkScore:  netScore,
		SecurityScore: secScore,
		SEOScore:      seoScore,
		Network:       netRep,
		Security:      secRep,
		SEO:           seoRep,
		Findings:      findings,
	}, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}
