package auditor

import (
	"context"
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
	reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reTag   = regexp.MustCompile(`(?is)<(meta|link)\b([^>]*)/?>`)
	reAttr  = regexp.MustCompile(`(?is)([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

func analyzeSEO(ctx context.Context, client *http.Client, finalURL string, headers http.Header, body string) (SEOReport, []Finding) {
	rep := SEOReport{
		XRobotsTag: strings.TrimSpace(headers.Get("X-Robots-Tag")),
	}
	var findings []Finding

	if m := reTitle.FindStringSubmatch(body); len(m) > 1 {
		rep.Title = normalizeWhitespace(html.UnescapeString(m[1]))
		rep.TitleLength = utf8.RuneCountInString(rep.Title)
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

		_, sitemapOK := checkResourceOK(ctx, client, origin+"/sitemap.xml")
		rep.SitemapXMLFound = sitemapOK
		if !sitemapOK {
			findings = append(findings, Finding{
				Code:     "seo_missing_sitemap",
				Pillar:   PillarSEO,
				Severity: SeverityInfo,
				Message:  "Arquivo /sitemap.xml não encontrado",
			})
		}
	}

	return rep, findings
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
