package auditor

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	reTitle        = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reHTMLTag      = regexp.MustCompile(`(?is)<html\b([^>]*)>`)
	reH1           = regexp.MustCompile(`(?is)<h1[^>]*>(.*?)</h1>`)
	reStripTags    = regexp.MustCompile(`(?is)<[^>]+>`)
	reTag          = regexp.MustCompile(`(?is)<(meta|link)\b([^>]*)/?>`)
	reAttr         = regexp.MustCompile(`(?is)([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	reJSONLD       = regexp.MustCompile(`(?is)<script[^>]*type\s*=\s*["']application/ld\+json["'][^>]*>(.*?)</script>`)
	reMixedContent = regexp.MustCompile(`(?is)<(?:script|img|iframe|source|audio|video|link)\b[^>]*\b(?:src|href)\s*=\s*["'](http://[^"']+)["']`)
	reSitemapLoc   = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)
)

func analyzeSEO(ctx context.Context, client *http.Client, finalURL string, headers http.Header, body string, sitemapSampleLimit int) (SEOReport, []Finding) {
	rep := SEOReport{
		XRobotsTag: strings.TrimSpace(headers.Get("X-Robots-Tag")),
	}
	var findings []Finding

	if m := reHTMLTag.FindStringSubmatch(body); len(m) > 1 {
		attrs := parseAttrs(m[1])
		rep.HTMLLang = strings.TrimSpace(attrs["lang"])
	}

	if m := reTitle.FindStringSubmatch(body); len(m) > 1 {
		rep.Title = normalizeWhitespace(html.UnescapeString(m[1]))
		rep.TitleLength = utf8.RuneCountInString(rep.Title)
	}

	h1Matches := reH1.FindAllStringSubmatch(body, -1)
	rep.H1Count = len(h1Matches)
	if len(h1Matches) > 0 {
		plain := reStripTags.ReplaceAllString(h1Matches[0][1], " ")
		rep.H1Text = normalizeWhitespace(html.UnescapeString(plain))
	}

	for _, jm := range reJSONLD.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(jm[1])
		if raw == "" {
			continue
		}
		rep.HasJSONLD = true
		rep.JSONLDTypes = appendUnique(rep.JSONLDTypes, extractJSONLDTypes(raw)...)
	}

	for _, match := range reTag.FindAllStringSubmatch(body, -1) {
		tagName := strings.ToLower(match[1])
		attrs := parseAttrs(match[2])

		switch tagName {
		case "meta":
			name := strings.ToLower(attrs["name"])
			prop := strings.ToLower(attrs["property"])
			content := normalizeWhitespace(html.UnescapeString(attrs["content"]))

			switch name {
			case "description":
				if rep.Description == "" {
					rep.Description = content
					rep.DescriptionLength = utf8.RuneCountInString(content)
				}
			case "viewport":
				if content != "" {
					rep.HasViewport = true
				}
			case "robots", "googlebot":
				if rep.RobotsMeta == "" {
					rep.RobotsMeta = content
				} else if content != "" {
					rep.RobotsMeta += ", " + content
				}
			case "twitter:card":
				rep.TwitterCard = content
			case "twitter:title":
				rep.TwitterTitle = content
			case "twitter:image":
				rep.TwitterImage = content
			}

			switch prop {
			case "og:title":
				rep.OGTitle = content
			case "og:description":
				rep.OGDescription = content
			case "og:image":
				rep.OGImage = content
			case "og:url":
				rep.OGURL = content
			}

		case "link":
			rel := strings.ToLower(attrs["rel"])
			if hasToken(rel, "canonical") && rep.Canonical == "" {
				rep.Canonical = strings.TrimSpace(attrs["href"])
			}
			if hasToken(rel, "icon") || hasToken(rel, "apple-touch-icon") || strings.Contains(rel, "shortcut icon") {
				if strings.TrimSpace(attrs["href"]) != "" {
					rep.HasFavicon = true
				}
			}
		}
	}

	// Detect noindex in either <meta name="robots"> or X-Robots-Tag header
	if strings.Contains(strings.ToLower(rep.RobotsMeta), "noindex") ||
		strings.Contains(strings.ToLower(rep.XRobotsTag), "noindex") {
		rep.HasNoIndex = true
		findings = append(findings, Finding{
			Code:     "seo_noindex_detected",
			Pillar:   PillarSEO,
			Severity: SeverityCritical,
			Message:  "Diretiva noindex detectada em produção — buscadores não irão indexar esta página",
		})
	}

	if rep.Title == "" {
		findings = append(findings, Finding{
			Code:     "seo_missing_title",
			Pillar:   PillarSEO,
			Severity: SeverityCritical,
			Message:  "Tag <title> ausente ou vazia",
		})
	} else if rep.TitleLength < 10 || rep.TitleLength > 70 {
		findings = append(findings, Finding{
			Code:     "seo_title_length",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  fmt.Sprintf("Comprimento do <title> (%d chars) fora da faixa recomendada (10–70)", rep.TitleLength),
		})
	}

	if rep.Description == "" {
		findings = append(findings, Finding{
			Code:     "seo_missing_description",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Meta description ausente",
		})
	} else if rep.DescriptionLength < 50 || rep.DescriptionLength > 165 {
		findings = append(findings, Finding{
			Code:     "seo_description_length",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  fmt.Sprintf("Comprimento da meta description (%d chars) fora da faixa recomendada (50–165)", rep.DescriptionLength),
		})
	}

	if rep.Canonical == "" {
		findings = append(findings, Finding{
			Code:     "seo_missing_canonical",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Link rel=\"canonical\" ausente",
		})
	}

	if rep.HTMLLang == "" {
		findings = append(findings, Finding{
			Code:     "seo_missing_lang",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  "Atributo lang ausente na tag <html>",
		})
	}

	if !rep.HasViewport {
		findings = append(findings, Finding{
			Code:     "seo_missing_viewport",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  "Meta tag viewport ausente (impacta mobile-first indexing)",
		})
	}

	if !rep.HasFavicon {
		findings = append(findings, Finding{
			Code:     "seo_missing_favicon",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  "Link de favicon ausente no HTML",
		})
	}

	if rep.H1Count == 0 {
		findings = append(findings, Finding{
			Code:     "seo_missing_h1",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  "Tag <h1> ausente na página",
		})
	} else if rep.H1Count > 1 {
		findings = append(findings, Finding{
			Code:     "seo_multiple_h1",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  fmt.Sprintf("Múltiplas tags <h1> detectadas (%d)", rep.H1Count),
		})
	}

	if rep.OGTitle == "" || rep.OGDescription == "" || rep.OGImage == "" {
		findings = append(findings, Finding{
			Code:     "seo_incomplete_opengraph",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Tags OpenGraph incompletas (esperado og:title, og:description e og:image)",
		})
	}

	// Verify og:image is actually reachable (catches broken social cards!)
	if rep.OGImage != "" {
		ogImgURL := resolveURL(finalURL, rep.OGImage)
		status, ok := checkResourceOK(ctx, client, ogImgURL)
		rep.OGImageStatus = status
		rep.OGImageOK = &ok
		if !ok {
			findings = append(findings, Finding{
				Code:     "seo_broken_og_image",
				Pillar:   PillarSEO,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("Imagem og:image inacessível (%s, HTTP %d)", ogImgURL, status),
			})
		}
	}

	if rep.TwitterCard == "" {
		findings = append(findings, Finding{
			Code:     "seo_missing_twitter_card",
			Pillar:   PillarSEO,
			Severity: SeverityInfo,
			Message:  "Meta twitter:card ausente",
		})
	}

	// Check /robots.txt and /sitemap.xml
	if origin := originURL(finalURL); origin != "" {
		robotsBody, robotsOK := fetchSmallText(ctx, client, origin+"/robots.txt")
		rep.RobotsTxtFound = robotsOK
		if !robotsOK {
			findings = append(findings, Finding{
				Code:     "seo_missing_robots_txt",
				Pillar:   PillarSEO,
				Severity: SeverityInfo,
				Message:  "Arquivo /robots.txt não encontrado",
			})
		} else if robotsBlocksAll(robotsBody) {
			rep.RobotsTxtBlocksAll = true
			findings = append(findings, Finding{
				Code:     "seo_robots_blocks_all",
				Pillar:   PillarSEO,
				Severity: SeverityCritical,
				Message:  "robots.txt bloqueia todos os crawlers (User-agent: * / Disallow: /)",
			})
		}

		sitemapBody, sitemapOK := fetchSmallText(ctx, client, origin+"/sitemap.xml")
		rep.SitemapXMLFound = sitemapOK
		if !sitemapOK {
			findings = append(findings, Finding{
				Code:     "seo_missing_sitemap",
				Pillar:   PillarSEO,
				Severity: SeverityInfo,
				Message:  "Arquivo /sitemap.xml não encontrado",
			})
		} else if sitemapSampleLimit > 0 {
			samples, sampleFindings := sampleSitemapURLs(ctx, client, sitemapBody, finalURL, sitemapSampleLimit)
			rep.SitemapSample = samples
			findings = append(findings, sampleFindings...)
		}
	}

	return rep, findings
}

func detectMixedContent(usesHTTPS bool, body string) ([]string, []Finding) {
	if !usesHTTPS {
		return nil, nil
	}
	var urls []string
	seen := make(map[string]struct{})
	for _, m := range reMixedContent.FindAllStringSubmatch(body, -1) {
		u := strings.TrimSpace(m[1])
		if u == "" {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		urls = append(urls, u)
		if len(urls) >= 10 {
			break
		}
	}
	if len(urls) == 0 {
		return nil, nil
	}
	return urls, []Finding{{
		Code:     "sec_mixed_content",
		Pillar:   PillarSecurity,
		Severity: SeverityWarning,
		Message:  fmt.Sprintf("Mixed content detectado: %d recurso(s) carregados via HTTP em página HTTPS", len(urls)),
	}}
}

func sampleSitemapURLs(ctx context.Context, client *http.Client, sitemapXML, rootURL string, limit int) ([]SitemapSampleResult, []Finding) {
	matches := reSitemapLoc.FindAllStringSubmatch(sitemapXML, -1)
	if len(matches) == 0 {
		return nil, nil
	}

	var results []SitemapSampleResult
	var findings []Finding
	checked := 0
	for _, m := range matches {
		if checked >= limit {
			break
		}
		loc := strings.TrimSpace(html.UnescapeString(m[1]))
		if loc == "" || loc == rootURL || strings.HasSuffix(strings.ToLower(loc), ".xml") {
			continue
		}
		checked++
		res := checkSitemapPage(ctx, client, loc)
		results = append(results, res)
		if !res.OK {
			findings = append(findings, Finding{
				Code:     "seo_sitemap_broken_url",
				Pillar:   PillarSEO,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("URL do sitemap inacessível (%s, HTTP %d)", loc, res.StatusCode),
			})
		} else if res.HasNoIndex {
			findings = append(findings, Finding{
				Code:     "seo_sitemap_noindex",
				Pillar:   PillarSEO,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("URL listada no sitemap possui diretiva noindex (%s)", loc),
			})
		}
	}
	return results, findings
}

func checkSitemapPage(ctx context.Context, client *http.Client, pageURL string) SitemapSampleResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return SitemapSampleResult{URL: pageURL}
	}
	req.Header.Set("User-Agent", defaultAuditUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return SitemapSampleResult{URL: pageURL}
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	bodyStr := string(b)
	xRobots := strings.ToLower(resp.Header.Get("X-Robots-Tag"))

	hasNoIndex := strings.Contains(xRobots, "noindex")
	if !hasNoIndex {
		for _, match := range reTag.FindAllStringSubmatch(bodyStr, -1) {
			if strings.ToLower(match[1]) != "meta" {
				continue
			}
			attrs := parseAttrs(match[2])
			name := strings.ToLower(attrs["name"])
			if (name == "robots" || name == "googlebot") && strings.Contains(strings.ToLower(attrs["content"]), "noindex") {
				hasNoIndex = true
				break
			}
		}
	}

	return SitemapSampleResult{
		URL:        pageURL,
		StatusCode: resp.StatusCode,
		OK:         resp.StatusCode >= 200 && resp.StatusCode < 300,
		HasNoIndex: hasNoIndex,
	}
}

func extractJSONLDTypes(raw string) []string {
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	var types []string
	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case map[string]any:
			if t, ok := val["@type"]; ok {
				switch tv := t.(type) {
				case string:
					if tv != "" {
						types = appendUnique(types, tv)
					}
				case []any:
					for _, item := range tv {
						if s, ok := item.(string); ok && s != "" {
							types = appendUnique(types, s)
						}
					}
				}
			}
			if g, ok := val["@graph"]; ok {
				walk(g)
			}
		case []any:
			for _, item := range val {
				walk(item)
			}
		}
	}
	walk(parsed)
	return types
}

func appendUnique(dst []string, items ...string) []string {
	for _, item := range items {
		exists := false
		for _, cur := range dst {
			if cur == item {
				exists = true
				break
			}
		}
		if !exists {
			dst = append(dst, item)
		}
	}
	return dst
}

func parseAttrs(raw string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range reAttr.FindAllStringSubmatch(raw, -1) {
		key := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		if val == "" {
			val = m[4]
		}
		attrs[key] = val
	}
	return attrs
}

func hasToken(attr, token string) bool {
	for _, f := range strings.Fields(attr) {
		if f == token {
			return true
		}
	}
	return false
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func resolveURL(baseRaw, refRaw string) string {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return refRaw
	}
	ref, err := url.Parse(refRaw)
	if err != nil {
		return refRaw
	}
	return base.ResolveReference(ref).String()
}

func originURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func checkResourceOK(ctx context.Context, client *http.Client, targetURL string) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", defaultAuditUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	resp.Body.Close()

	// Some servers reject HEAD with 405; fallback to GET
	if resp.StatusCode == http.StatusMethodNotAllowed {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, false
		}
		req.Header.Set("User-Agent", defaultAuditUserAgent)
		resp, err = client.Do(req)
		if err != nil {
			return 0, false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}

	return resp.StatusCode, resp.StatusCode >= 200 && resp.StatusCode < 300
}

func fetchSmallText(ctx context.Context, client *http.Client, targetURL string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", defaultAuditUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return string(b), true
}

func robotsBlocksAll(content string) bool {
	inWildcardAgent := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "user-agent":
			inWildcardAgent = (val == "*")
		case "disallow":
			if inWildcardAgent && val == "/" {
				return true
			}
		}
	}
	return false
}
