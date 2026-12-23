package auditor

import "fmt"

// DetectRegressions compares a newly completed audit report against the previous one.
func DetectRegressions(prev, curr Report) []Regression {
	var regs []Regression

	// Critical SEO regressions
	if !prev.SEO.HasNoIndex && curr.SEO.HasNoIndex {
		regs = append(regs, Regression{
			Code:     "reg_noindex_added",
			Pillar:   PillarSEO,
			Severity: SeverityCritical,
			Message:  "Regressão crítica: diretiva noindex passou a aparecer na página",
		})
	}
	if !prev.SEO.RobotsTxtBlocksAll && curr.SEO.RobotsTxtBlocksAll {
		regs = append(regs, Regression{
			Code:     "reg_robots_blocks_all",
			Pillar:   PillarSEO,
			Severity: SeverityCritical,
			Message:  "Regressão crítica: robots.txt passou a bloquear todos os crawlers",
		})
	}
	if prev.SEO.Title != "" && curr.SEO.Title == "" {
		regs = append(regs, Regression{
			Code:     "reg_title_removed",
			Pillar:   PillarSEO,
			Severity: SeverityCritical,
			Message:  "Tag <title> desapareceu em relação à auditoria anterior",
		})
	}
	if prev.SEO.Description != "" && curr.SEO.Description == "" {
		regs = append(regs, Regression{
			Code:     "reg_description_removed",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Meta description desapareceu em relação à auditoria anterior",
		})
	}
	if prev.SEO.Canonical != "" && curr.SEO.Canonical == "" {
		regs = append(regs, Regression{
			Code:     "reg_canonical_removed",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Link canonical desapareceu em relação à auditoria anterior",
		})
	}
	if prev.SEO.OGImageOK != nil && *prev.SEO.OGImageOK && (curr.SEO.OGImageOK == nil || !*curr.SEO.OGImageOK) {
		regs = append(regs, Regression{
			Code:     "reg_og_image_broken",
			Pillar:   PillarSEO,
			Severity: SeverityWarning,
			Message:  "Imagem og:image quebrou ou foi removida",
		})
	}

	// Network regressions
	if prev.Network.UsesHTTPS && !curr.Network.UsesHTTPS {
		regs = append(regs, Regression{
			Code:     "reg_https_lost",
			Pillar:   PillarNetwork,
			Severity: SeverityCritical,
			Message:  "URL final deixou de usar HTTPS",
		})
	}

	// Security header removals
	prevMissing := make(map[string]bool, len(prev.Security.MissingHeaders))
	for _, h := range prev.Security.MissingHeaders {
		prevMissing[h] = true
	}
	for _, h := range curr.Security.MissingHeaders {
		if !prevMissing[h] {
			regs = append(regs, Regression{
				Code:     "reg_security_header_removed",
				Pillar:   PillarSecurity,
				Severity: SeverityWarning,
				Message:  fmt.Sprintf("Header de segurança %s foi removido", h),
			})
		}
	}

	// Significant overall score drop
	if prev.HealthScore-curr.HealthScore >= 10 {
		regs = append(regs, Regression{
			Code:     "reg_score_drop",
			Pillar:   PillarNetwork,
			Severity: SeverityWarning,
			Message:  fmt.Sprintf("Health Score caiu de %d para %d", prev.HealthScore, curr.HealthScore),
		})
	}

	if regs == nil {
		return []Regression{}
	}
	return regs
}

// CompareReports builds a full visual diff between a baseline report and a newer report.
func CompareReports(base, curr Report) ReportDiff {
	findingKey := func(f Finding) string {
		return f.Code + "\x00" + f.Message
	}

	baseKeys := make(map[string]struct{}, len(base.Findings))
	for _, f := range base.Findings {
		baseKeys[findingKey(f)] = struct{}{}
	}
	currKeys := make(map[string]struct{}, len(curr.Findings))
	for _, f := range curr.Findings {
		currKeys[findingKey(f)] = struct{}{}
	}

	added := make([]Finding, 0)
	for _, f := range curr.Findings {
		if _, ok := baseKeys[findingKey(f)]; !ok {
			added = append(added, f)
		}
	}

	resolved := make([]Finding, 0)
	for _, f := range base.Findings {
		if _, ok := currKeys[findingKey(f)]; !ok {
			resolved = append(resolved, f)
		}
	}

	return ReportDiff{
		HealthDelta:      int(curr.HealthScore) - int(base.HealthScore),
		NetworkDelta:     int(curr.NetworkScore) - int(base.NetworkScore),
		SecurityDelta:    int(curr.SecurityScore) - int(base.SecurityScore),
		SEODelta:         int(curr.SEOScore) - int(base.SEOScore),
		AddedFindings:    added,
		ResolvedFindings: resolved,
		Regressions:      DetectRegressions(base, curr),
	}
}
