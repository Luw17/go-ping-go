package auditor

import "math"

func computeScores(findings []Finding) (health, network, security, seo int16) {
	netScore := 100
	secScore := 100
	seoScore := 100

	for _, f := range findings {
		penalty := penaltyFor(f.Severity)
		switch f.Pillar {
		case PillarNetwork:
			netScore -= penalty
		case PillarSecurity:
			secScore -= penalty
		case PillarSEO:
			seoScore -= penalty
		}
	}

	netScore = clampScore(netScore)
	secScore = clampScore(secScore)
	seoScore = clampScore(seoScore)

	weighted := math.Round(float64(netScore)*0.30 + float64(secScore)*0.35 + float64(seoScore)*0.35)
	return int16(clampScore(int(weighted))), int16(netScore), int16(secScore), int16(seoScore)
}

func penaltyFor(sev Severity) int {
	switch sev {
	case SeverityCritical:
		return 35
	case SeverityWarning:
		return 12
	case SeverityInfo:
		return 4
	default:
		return 0
	}
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
