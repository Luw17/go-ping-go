package auditor

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
)

var reSlugClean = regexp.MustCompile(`[^a-z0-9]+`)

// PDFFilename returns a clean, predictable filename for an audit PDF report.
func PDFFilename(targetName string, auditedAt time.Time) string {
	slug := strings.ToLower(strings.TrimSpace(targetName))
	slug = reSlugClean.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "site"
	}
	if auditedAt.IsZero() {
		auditedAt = time.Now().UTC()
	}
	return fmt.Sprintf("gopinggo-audit-%s-%s.pdf", slug, auditedAt.UTC().Format("20060102-1504"))
}

// RenderPDF builds a standardized, clean PDF report for a completed audit.
func RenderPDF(targetName, triggerType string, report Report, regressions []Regression) ([]byte, error) {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(15, 16, 15)
	pdf.SetAutoPageBreak(true, 18)

	tr := pdf.UnicodeTranslatorFromDescriptor("")
	t := func(s string) string {
		return tr(s)
	}

	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(120, 130, 150)
		pdf.CellFormat(0, 6, t(fmt.Sprintf("Go Ping Go — Relatório de Auditoria Técnica, Segurança e SEO  |  Página %d", pdf.PageNo())), "", 0, "C", false, 0, "")
	})

	pdf.AddPage()

	// Header banner
	pdf.SetFillColor(18, 26, 47)
	pdf.Rect(0, 0, 210, 34, "F")

	pdf.SetY(9)
	pdf.SetTextColor(255, 255, 255)
	pdf.SetFont("Helvetica", "B", 16)
	pdf.CellFormat(0, 8, t("Go Ping Go — Relatório de Auditoria"), "", 1, "L", false, 0, "")

	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(180, 198, 230)
	metaLine := fmt.Sprintf("%s  •  %s", targetName, report.Network.FinalURL)
	if report.Network.FinalURL == "" {
		metaLine = targetName
	}
	pdf.CellFormat(0, 6, t(metaLine), "", 1, "L", false, 0, "")

	pdf.SetY(39)
	pdf.SetTextColor(90, 100, 120)
	pdf.SetFont("Helvetica", "", 9)
	auditedStr := report.AuditedAt.UTC().Format("02/01/2006 15:04:05 UTC")
	pdf.CellFormat(0, 5, t(fmt.Sprintf("Data: %s   |   Origem: %s   |   Duração: %dms   |   HTTP %d",
		auditedStr, strings.ToUpper(triggerType), report.DurationMS, report.Network.StatusCode)), "", 1, "L", false, 0, "")
	pdf.Ln(4)

	// Score cards (4 columns across 180mm usable width, all aligned on the same row)
	cardsY := pdf.GetY()
	drawScoreCard(pdf, t, 15, cardsY, 42, "Health Score", report.HealthScore)
	drawScoreCard(pdf, t, 61, cardsY, 42, "Rede & TLS", report.NetworkScore)
	drawScoreCard(pdf, t, 107, cardsY, 42, "Segurança", report.SecurityScore)
	drawScoreCard(pdf, t, 153, cardsY, 42, "SEO & Social", report.SEOScore)
	pdf.SetY(cardsY + 26)

	// Regressions (if any)
	if len(regressions) > 0 {
		drawSectionTitle(pdf, t, fmt.Sprintf("Regressões Detectadas (%d)", len(regressions)), 185, 28, 28)
		for _, reg := range regressions {
			drawFindingRow(pdf, t, string(reg.Severity), string(reg.Pillar), reg.Message)
		}
		pdf.Ln(3)
	}

	// Findings
	drawSectionTitle(pdf, t, fmt.Sprintf("Achados da Auditoria (%d)", len(report.Findings)), 30, 58, 138)
	if len(report.Findings) == 0 {
		pdf.SetFont("Helvetica", "", 9.5)
		pdf.SetTextColor(22, 128, 61)
		pdf.CellFormat(0, 7, t("Nenhum problema encontrado nos 3 pilares analisados."), "", 1, "L", false, 0, "")
	} else {
		for _, f := range report.Findings {
			drawFindingRow(pdf, t, string(f.Severity), string(f.Pillar), f.Message)
		}
	}
	pdf.Ln(4)

	// Pillar 1: Network & TLS
	drawSectionTitle(pdf, t, "1. Rede & SSL/TLS", 30, 58, 138)
	drawKV(pdf, t, "URL inicial", report.Network.InitialURL)
	drawKV(pdf, t, "URL final", report.Network.FinalURL)
	drawKV(pdf, t, "Status HTTP", fmt.Sprintf("%d", report.Network.StatusCode))
	drawKV(pdf, t, "HTTPS ativo", boolPT(report.Network.UsesHTTPS))
	drawKV(pdf, t, "Redirecionamentos", fmt.Sprintf("%d hop(s)", len(report.Network.Redirects)))
	if report.Network.TLSVersion != "" {
		drawKV(pdf, t, "Versão TLS", report.Network.TLSVersion)
	}
	if report.Network.TLSIssuer != "" {
		drawKV(pdf, t, "Emissor SSL", report.Network.TLSIssuer)
	}
	if report.Network.TLSExpiresAt != nil {
		daysStr := ""
		if report.Network.TLSDaysRemaining != nil {
			daysStr = fmt.Sprintf(" (%d dias restantes)", *report.Network.TLSDaysRemaining)
		}
		drawKV(pdf, t, "Validade SSL", report.Network.TLSExpiresAt.UTC().Format("02/01/2006")+daysStr)
	}
	pdf.Ln(3)

	// Pillar 2: Security
	drawSectionTitle(pdf, t, "2. Headers de Segurança", 30, 58, 138)
	drawKV(pdf, t, "HSTS", presentOrMissing(report.Security.HSTS))
	drawKV(pdf, t, "CSP", presentOrMissing(report.Security.CSP))
	drawKV(pdf, t, "X-Frame-Options", presentOrMissing(report.Security.XFrameOptions))
	drawKV(pdf, t, "X-Content-Type-Options", presentOrMissing(report.Security.XContentTypeOptions))
	drawKV(pdf, t, "Referrer-Policy", presentOrMissing(report.Security.ReferrerPolicy))
	if len(report.Security.ExposedHeaders) > 0 {
		drawKV(pdf, t, "Headers expostos", strings.Join(report.Security.ExposedHeaders, " | "))
	}
	pdf.Ln(3)

	// Pillar 3: SEO & Social
	drawSectionTitle(pdf, t, "3. SEO Técnico & Social", 30, 58, 138)
	drawKV(pdf, t, "Title", fmt.Sprintf("%s (%d chars)", emptyDash(report.SEO.Title), report.SEO.TitleLength))
	drawKV(pdf, t, "Meta Description", fmt.Sprintf("%s (%d chars)", emptyDash(report.SEO.Description), report.SEO.DescriptionLength))
	drawKV(pdf, t, "Canonical", emptyDash(report.SEO.Canonical))
	drawKV(pdf, t, "Noindex detectado", boolPT(report.SEO.HasNoIndex))
	drawKV(pdf, t, "OpenGraph Title", emptyDash(report.SEO.OGTitle))
	ogImgVal := emptyDash(report.SEO.OGImage)
	if report.SEO.OGImageOK != nil {
		if *report.SEO.OGImageOK {
			ogImgVal += fmt.Sprintf(" (OK, HTTP %d)", report.SEO.OGImageStatus)
		} else {
			ogImgVal += fmt.Sprintf(" (QUEBRADA, HTTP %d)", report.SEO.OGImageStatus)
		}
	}
	drawKV(pdf, t, "OpenGraph Image", ogImgVal)
	drawKV(pdf, t, "Twitter Card", emptyDash(report.SEO.TwitterCard))
	robotsStatus := "Ausente"
	if report.SEO.RobotsTxtFound {
		robotsStatus = "Encontrado"
		if report.SEO.RobotsTxtBlocksAll {
			robotsStatus += " (BLOQUEIA TODOS OS CRAWLERS)"
		}
	}
	drawKV(pdf, t, "robots.txt", robotsStatus)
	drawKV(pdf, t, "sitemap.xml", boolFoundPT(report.SEO.SitemapXMLFound))

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("render pdf: %w", err)
	}
	return buf.Bytes(), nil
}

// FormatSummaryText produces a concise human-readable summary suitable for Discord/Telegram/Email.
func FormatSummaryText(targetName string, report Report, regressions []Regression) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Relatório de Auditoria — %s\n", targetName)
	fmt.Fprintf(&b, "URL: %s (HTTP %d)\n", report.Network.FinalURL, report.Network.StatusCode)
	fmt.Fprintf(&b, "Health Score: %d/100 (Rede: %d | Segurança: %d | SEO: %d)\n",
		report.HealthScore, report.NetworkScore, report.SecurityScore, report.SEOScore)

	if len(regressions) > 0 {
		fmt.Fprintf(&b, "\nRegressões (%d):\n", len(regressions))
		for _, r := range regressions {
			fmt.Fprintf(&b, "• [%s] %s\n", strings.ToUpper(string(r.Severity)), r.Message)
		}
	}

	if len(report.Findings) == 0 {
		b.WriteString("\nNenhum problema encontrado.")
	} else {
		limit := len(report.Findings)
		if limit > 8 {
			limit = 8
		}
		fmt.Fprintf(&b, "\nAchados (%d):\n", len(report.Findings))
		for i := 0; i < limit; i++ {
			f := report.Findings[i]
			fmt.Fprintf(&b, "• [%s] (%s) %s\n", strings.ToUpper(string(f.Severity)), f.Pillar, f.Message)
		}
		if len(report.Findings) > limit {
			fmt.Fprintf(&b, "... e mais %d achado(s) no relatório completo.\n", len(report.Findings)-limit)
		}
	}
	return strings.TrimSpace(b.String())
}

func drawScoreCard(pdf *fpdf.Fpdf, t func(string) string, x, y, w float64, label string, score int16) {
	r, g, b := scoreRGB(score)
	pdf.SetFillColor(244, 246, 250)
	pdf.SetDrawColor(218, 224, 236)
	pdf.RoundedRect(x, y, w, 20, 2, "1234", "FD")

	pdf.SetXY(x, y+3)
	pdf.SetFont("Helvetica", "", 8)
	pdf.SetTextColor(90, 100, 120)
	pdf.CellFormat(w, 4, t(label), "", 1, "C", false, 0, "")

	pdf.SetX(x)
	pdf.SetFont("Helvetica", "B", 14)
	pdf.SetTextColor(r, g, b)
	pdf.CellFormat(w, 9, fmt.Sprintf("%d/100", score), "", 0, "C", false, 0, "")
}

func drawSectionTitle(pdf *fpdf.Fpdf, t func(string) string, title string, r, g, b int) {
	pdf.SetFont("Helvetica", "B", 11)
	pdf.SetTextColor(r, g, b)
	pdf.CellFormat(0, 7, t(title), "B", 1, "L", false, 0, "")
	pdf.Ln(2)
}

func drawFindingRow(pdf *fpdf.Fpdf, t func(string) string, sev, pillar, msg string) {
	r, g, b := 71, 85, 105
	switch Severity(sev) {
	case SeverityCritical:
		r, g, b = 185, 28, 28
	case SeverityWarning:
		r, g, b = 180, 83, 9
	}

	pdf.SetFont("Helvetica", "B", 8.5)
	pdf.SetTextColor(r, g, b)
	badge := fmt.Sprintf("[%s / %s]", strings.ToUpper(sev), strings.ToUpper(pillar))
	pdf.CellFormat(38, 5.5, t(badge), "", 0, "L", false, 0, "")

	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(30, 41, 59)
	pdf.MultiCell(0, 5.5, t(msg), "", "L", false)
}

func drawKV(pdf *fpdf.Fpdf, t func(string) string, key, value string) {
	pdf.SetFont("Helvetica", "B", 8.5)
	pdf.SetTextColor(71, 85, 105)
	pdf.CellFormat(46, 5.5, t(key+":"), "", 0, "L", false, 0, "")

	pdf.SetFont("Helvetica", "", 8.5)
	pdf.SetTextColor(30, 41, 59)
	pdf.MultiCell(0, 5.5, t(value), "", "L", false)
}

func scoreRGB(score int16) (int, int, int) {
	if score >= 80 {
		return 22, 163, 74
	}
	if score >= 50 {
		return 217, 119, 6
	}
	return 220, 38, 38
}

func boolPT(v bool) string {
	if v {
		return "Sim"
	}
	return "Não"
}

func boolFoundPT(v bool) string {
	if v {
		return "Encontrado"
	}
	return "Ausente"
}

func presentOrMissing(v string) string {
	if strings.TrimSpace(v) == "" {
		return "Ausente"
	}
	runes := []rune(v)
	if len(runes) > 90 {
		return "Presente (" + string(runes[:87]) + "...)"
	}
	return "Presente (" + v + ")"
}

func emptyDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return v
}
