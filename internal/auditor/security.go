package auditor

import (
	"net/http"
	"strings"
)

func analyzeSecurity(headers http.Header) (SecurityReport, []Finding) {
	rep := SecurityReport{
		HSTS:                strings.TrimSpace(headers.Get("Strict-Transport-Security")),
		CSP:                 strings.TrimSpace(headers.Get("Content-Security-Policy")),
		XFrameOptions:       strings.TrimSpace(headers.Get("X-Frame-Options")),
		XContentTypeOptions: strings.TrimSpace(headers.Get("X-Content-Type-Options")),
		ReferrerPolicy:      strings.TrimSpace(headers.Get("Referrer-Policy")),
		PermissionsPolicy:   strings.TrimSpace(headers.Get("Permissions-Policy")),
		ServerHeader:        strings.TrimSpace(headers.Get("Server")),
		PoweredByHeader:     strings.TrimSpace(headers.Get("X-Powered-By")),
		MissingHeaders:      []string{},
		ExposedHeaders:      []string{},
	}

	var findings []Finding

	if rep.HSTS == "" {
		rep.MissingHeaders = append(rep.MissingHeaders, "Strict-Transport-Security")
		findings = append(findings, Finding{
			Code:     "sec_missing_hsts",
			Pillar:   PillarSecurity,
			Severity: SeverityWarning,
			Message:  "Header Strict-Transport-Security (HSTS) ausente",
		})
	}
	if rep.CSP == "" {
		rep.MissingHeaders = append(rep.MissingHeaders, "Content-Security-Policy")
		findings = append(findings, Finding{
			Code:     "sec_missing_csp",
			Pillar:   PillarSecurity,
			Severity: SeverityWarning,
			Message:  "Header Content-Security-Policy (CSP) ausente",
		})
	}
	if rep.XFrameOptions == "" {
		rep.MissingHeaders = append(rep.MissingHeaders, "X-Frame-Options")
		findings = append(findings, Finding{
			Code:     "sec_missing_x_frame_options",
			Pillar:   PillarSecurity,
			Severity: SeverityWarning,
			Message:  "Header X-Frame-Options ausente (proteção contra clickjacking)",
		})
	}
	if !strings.EqualFold(rep.XContentTypeOptions, "nosniff") {
		rep.MissingHeaders = append(rep.MissingHeaders, "X-Content-Type-Options")
		findings = append(findings, Finding{
			Code:     "sec_missing_x_content_type_options",
			Pillar:   PillarSecurity,
			Severity: SeverityWarning,
			Message:  "Header X-Content-Type-Options: nosniff ausente",
		})
	}
	if rep.ReferrerPolicy == "" {
		rep.MissingHeaders = append(rep.MissingHeaders, "Referrer-Policy")
		findings = append(findings, Finding{
			Code:     "sec_missing_referrer_policy",
			Pillar:   PillarSecurity,
			Severity: SeverityInfo,
			Message:  "Header Referrer-Policy ausente",
		})
	}

	if rep.ServerHeader != "" && strings.ContainsAny(rep.ServerHeader, "/0123456789") {
		rep.ExposedHeaders = append(rep.ExposedHeaders, "Server: "+rep.ServerHeader)
		findings = append(findings, Finding{
			Code:     "sec_exposed_server",
			Pillar:   PillarSecurity,
			Severity: SeverityInfo,
			Message:  "Header Server expõe versão do servidor (" + rep.ServerHeader + ")",
		})
	}
	if rep.PoweredByHeader != "" {
		rep.ExposedHeaders = append(rep.ExposedHeaders, "X-Powered-By: "+rep.PoweredByHeader)
		findings = append(findings, Finding{
			Code:     "sec_exposed_powered_by",
			Pillar:   PillarSecurity,
			Severity: SeverityWarning,
			Message:  "Header X-Powered-By expõe stack interna (" + rep.PoweredByHeader + ")",
		})
	}

	return rep, findings
}
