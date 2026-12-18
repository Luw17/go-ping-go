# Roadmap — Go Ping Go

## ✅ Concluído

### v1.0.0 — Core de Uptime, Auditoria e Alertas
- [x] Monitoramento HTTP/HTTPS com TTFB, latência total, validade SSL/TLS e retries configuráveis
- [x] Abertura e resolução automática de incidentes + retenção de histórico
- [x] Auditoria Técnica, Segurança e SEO com Health Score (0–100) e detecção de regressões (`JSONB`)
- [x] Alertas plugáveis (Discord, Telegram, Webhook genérico, Email SMTP)
- [x] API REST v1 + Painel Admin Web embutido + Status Page pública
- [x] Binário único + CLI (`serve`, `migrate`, `audit`, `version`) + Docker/GHCR + CI

### v1.1.x — Relatórios PDF & UX
- [x] Relatórios de auditoria padronizados em PDF (API `GET /api/v1/audits/{id}/pdf`, CLI `--pdf`, UI)
- [x] Envio sob demanda de auditoria para canais de alerta com anexo PDF (`POST /api/v1/audits/{id}/notify`)
- [x] Botão de copiar JSON na UI e fechamento de modais por backdrop / tecla `Escape`

### v2.0.0 — Multi-Protocolo, Observabilidade, CI/CD & MCP
- [x] **Edição completa na UI:** editar alvos/canais, pausar/reativar, headers customizados, tags, slug e eventos
- [x] **Status `degraded`:** threshold configurável de latência degradada (`degraded_ms`) + alerta `degraded`
- [x] **Gráficos e Histórico Visual:** sparkline SVG de latência + barras de disponibilidade de 30 dias no Admin e na Status Page
- [x] **Incidentes com nome do alvo** (JOIN nativo + histórico público na Status Page)
- [x] **Alertas granulares por alvo e por tags** (`target_ids` e `tags` em `alert_channels`)
- [x] **Janelas de manutenção** (`maintenance_until`) com supressão automática de alertas e indicador na Status Page
- [x] **Status Page por slug (`/status-page/{slug}`)** + **Badge SVG embutível (`/badge/{slug}.svg`)**
- [x] **Prometheus `/metrics`** expondo disponibilidade, latência degradada, Health Score, SSL e incidentes
- [x] **Validação de conteúdo no Uptime:** keyword literal ou `/regex/` (deve existir ou não deve existir)
- [x] **Novos tipos de monitor:** `http`, `tcp`, `dns` e `heartbeat` (Cron / Dead Man's Switch via `/heartbeat/{token}`)
- [x] **Auditoria aprofundada:** `<html lang>`, `<h1>`, `<meta name="viewport">`, favicon, `JSON-LD` (Schema.org), detecção de *mixed content* em HTTPS, amostragem multi-página via `/sitemap.xml` e endpoint/UI de **Diff visual** (`GET /api/v1/audits/{id}/diff`)
- [x] **CLI CI/CD:** flags `--min-score <0-100>`, `--fail-on-critical` e `--sitemap-sample <N>`
- [x] **Servidor MCP nativo (`POST /mcp`)** para consulta de status, incidentes, criação de alvos e execução de auditorias por agentes

---

## 🔮 Próximas Ideias (Futuro)
- [ ] Múltiplos usuários / RBAC / OAuth no painel administrativo
- [ ] Sondas distribuídas (multi-região) com consenso antes de abrir incidente
- [ ] Auditoria de Core Web Vitals / Lighthouse opcional via worker externo
- [ ] Exportação de relatórios mensais consolidados (SLA PDF automático por e-mail/Discord)
