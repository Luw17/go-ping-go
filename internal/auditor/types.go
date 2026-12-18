package auditor

import "time"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityWarning  Severity = "warning"
	SeverityInfo     Severity = "info"
)

type Pillar string

const (
	PillarNetwork  Pillar = "network"
	PillarSecurity Pillar = "security"
	PillarSEO      Pillar = "seo"
)

// Finding is a single actionable observation discovered during an audit.
type Finding struct {
	Code     string   `json:"code"`
	Pillar   Pillar   `json:"pillar"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Regression describes a degradation detected relative to the previous audit.
type Regression struct {
	Code     string   `json:"code"`
	Pillar   Pillar   `json:"pillar"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// ReportDiff summarizes score changes, added/resolved findings, and regressions between two audits.
type ReportDiff struct {
	HealthDelta      int          `json:"health_delta"`
	NetworkDelta     int          `json:"network_delta"`
	SecurityDelta    int          `json:"security_delta"`
	SEODelta         int          `json:"seo_delta"`
	AddedFindings    []Finding    `json:"added_findings"`
	ResolvedFindings []Finding    `json:"resolved_findings"`
	Regressions      []Regression `json:"regressions"`
}

type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location,omitempty"`
}

type NetworkReport struct {
	InitialURL       string        `json:"initial_url"`
	FinalURL         string        `json:"final_url"`
	StatusCode       int           `json:"status_code"`
	UsesHTTPS        bool          `json:"uses_https"`
	Redirects        []RedirectHop `json:"redirects"`
	TotalMS          int           `json:"total_ms"`
	TLSVersion       string        `json:"tls_version,omitempty"`
	TLSIssuer        string        `json:"tls_issuer,omitempty"`
	TLSExpiresAt     *time.Time    `json:"tls_expires_at,omitempty"`
	TLSDaysRemaining *int          `json:"tls_days_remaining,omitempty"`
}

type SecurityReport struct {
	HSTS                string   `json:"hsts,omitempty"`
	CSP                 string   `json:"csp,omitempty"`
	XFrameOptions       string   `json:"x_frame_options,omitempty"`
	XContentTypeOptions string   `json:"x_content_type_options,omitempty"`
	ReferrerPolicy      string   `json:"referrer_policy,omitempty"`
	PermissionsPolicy   string   `json:"permissions_policy,omitempty"`
	ServerHeader        string   `json:"server_header,omitempty"`
	PoweredByHeader     string   `json:"powered_by_header,omitempty"`
	MissingHeaders      []string `json:"missing_headers"`
	ExposedHeaders      []string `json:"exposed_headers"`
	MixedContentCount   int      `json:"mixed_content_count"`
	MixedContentURLs    []string `json:"mixed_content_urls,omitempty"`
}

type SitemapSampleResult struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	OK         bool   `json:"ok"`
	HasNoIndex bool   `json:"has_noindex"`
}

type SEOReport struct {
	Title             string `json:"title,omitempty"`
	TitleLength       int    `json:"title_length"`
	Description       string `json:"description,omitempty"`
	DescriptionLength int    `json:"description_length"`
	Canonical         string `json:"canonical,omitempty"`
	RobotsMeta        string `json:"robots_meta,omitempty"`
	XRobotsTag        string `json:"x_robots_tag,omitempty"`
	HasNoIndex        bool   `json:"has_noindex"`

	HTMLLang    string   `json:"html_lang,omitempty"`
	HasViewport bool     `json:"has_viewport"`
	HasFavicon  bool     `json:"has_favicon"`
	H1Count     int      `json:"h1_count"`
	H1Text      string   `json:"h1_text,omitempty"`
	HasJSONLD   bool     `json:"has_json_ld"`
	JSONLDTypes []string `json:"json_ld_types,omitempty"`

	OGTitle       string `json:"og_title,omitempty"`
	OGDescription string `json:"og_description,omitempty"`
	OGImage       string `json:"og_image,omitempty"`
	OGImageStatus int    `json:"og_image_status,omitempty"`
	OGImageOK     *bool  `json:"og_image_ok,omitempty"`
	OGURL         string `json:"og_url,omitempty"`

	TwitterCard  string `json:"twitter_card,omitempty"`
	TwitterTitle string `json:"twitter_title,omitempty"`
	TwitterImage string `json:"twitter_image,omitempty"`

	RobotsTxtFound     bool                  `json:"robots_txt_found"`
	RobotsTxtBlocksAll bool                  `json:"robots_txt_blocks_all"`
	SitemapXMLFound    bool                  `json:"sitemap_xml_found"`
	SitemapSample      []SitemapSampleResult `json:"sitemap_sample,omitempty"`
}

// Report is the full structured JSONB payload stored for an audit.
type Report struct {
	AuditedAt     time.Time      `json:"audited_at"`
	DurationMS    int            `json:"duration_ms"`
	HealthScore   int16          `json:"health_score"`
	NetworkScore  int16          `json:"network_score"`
	SecurityScore int16          `json:"security_score"`
	SEOScore      int16          `json:"seo_score"`
	Network       NetworkReport  `json:"network"`
	Security      SecurityReport `json:"security"`
	SEO           SEOReport      `json:"seo"`
	Findings      []Finding      `json:"findings"`
}
