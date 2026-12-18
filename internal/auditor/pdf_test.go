package auditor

import (
	"bytes"
	"testing"
	"time"
)

func TestRenderPDF_ValidDocument(t *testing.T) {
	now := time.Date(2026, 12, 18, 5, 30, 0, 0, time.UTC)
	days := 32
	ogOK := true
	rep := Report{
		AuditedAt:     now,
		DurationMS:    420,
		HealthScore:   94,
		NetworkScore:  100,
		SecurityScore: 88,
		SEOScore:      96,
		Network: NetworkReport{
			InitialURL:       "https://cms.luw17.online",
			FinalURL:         "https://cms.luw17.online",
			StatusCode:       200,
			UsesHTTPS:        true,
			TLSVersion:       "TLS 1.3",
			TLSIssuer:        "Let's Encrypt",
			TLSExpiresAt:     &now,
			TLSDaysRemaining: &days,
		},
		Security: SecurityReport{
			CSP:                 "default-src 'self'",
			XFrameOptions:       "DENY",
			XContentTypeOptions: "nosniff",
			ReferrerPolicy:      "strict-origin-when-cross-origin",
			MissingHeaders:      []string{"Strict-Transport-Security"},
		},
		SEO: SEOReport{
			Title:           "Go Content Go",
			TitleLength:     13,
			Description:     "CMS leve em Go",
			DescriptionLength: 14,
			Canonical:       "https://cms.luw17.online",
			OGTitle:         "Go Content Go",
			OGImage:         "https://cms.luw17.online/og.png",
			OGImageStatus:   200,
			OGImageOK:       &ogOK,
			RobotsTxtFound:  true,
			SitemapXMLFound: true,
		},
		Findings: []Finding{
			{
				Code:     "sec_missing_hsts",
				Pillar:   PillarSecurity,
				Severity: SeverityWarning,
				Message:  "Header Strict-Transport-Security (HSTS) ausente",
			},
		},
	}

	pdfBytes, err := RenderPDF("Go Content Go CMS", "manual", rep, nil)
	if err != nil {
		t.Fatalf("RenderPDF failed: %v", err)
	}
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		t.Fatalf("expected valid PDF header, got %q", string(pdfBytes[:min(16, len(pdfBytes))]))
	}
	if len(pdfBytes) < 1500 {
		t.Fatalf("expected non-trivial PDF size, got %d bytes", len(pdfBytes))
	}

	fname := PDFFilename("Go Content Go! CMS", now)
	if fname != "gopinggo-audit-go-content-go-cms-20261218-0530.pdf" {
		t.Fatalf("unexpected filename: %s", fname)
	}
}
