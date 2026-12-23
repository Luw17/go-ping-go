# Go Ping Go

> **Monitor de Uptime, Saúde Técnica e SEO em Produção — leve, self-hosted e feito em Go.**

**Go Ping Go** nasceu com uma ideia simples: um site pode responder `HTTP 200` e ainda assim estar **quebrado em produção** (um `noindex` esquecido no deploy, um certificado SSL vencendo, headers de segurança ausentes, *mixed content* ou uma imagem de OpenGraph quebrada).

Projetado para rodar com consumo mínimo de recursos em uma VPS modesta, ele une **monitoramento contínuo multi-protocolo**, **auditoria técnica/segurança/SEO**, **Prometheus `/metrics`**, **badges SVG**, **CI/CD CLI** e **servidor MCP nativo** em um único binário Go (`gopinggo`) + PostgreSQL.

---

## 🎯 Funcionalidades

* **Monitoramento Multi-Protocolo (`internal/monitor`):**
  * **HTTP/HTTPS:** TTFB, latência total, validade de certificado SSL/TLS, headers customizados, **validação de conteúdo por palavra-chave ou `/regex/`**, **threshold de latência degradada (`degraded_ms`)** e retries configuráveis.
  * **TCP (`host:port`)** e **DNS (`hostname`)** com verificação opcional de IP esperado.
  * **Heartbeat / Cron (Dead Man's Switch):** URL única `GET/POST /heartbeat/{token}` para monitorar backups e jobs agendados.
  * **Janelas de manutenção (`maintenance_until`)** com supressão automática de alertas.
* **Auditoria Técnica, Segurança & SEO (`internal/auditor`):**
  * Cadeia de redirecionamentos, TLS, headers de segurança (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), detecção de **mixed content** em HTTPS.
  * `<title>`, `<meta description>`, `canonical`, alerta crítico para `noindex`, `<html lang>`, `<h1>`, `viewport`, `favicon`, **JSON-LD (Schema.org)**, OpenGraph (`og:image` verificada), `robots.txt` e **amostragem multi-página de `sitemap.xml`**.
  * **Health Score (0–100)**, **detecção de regressões**, **diff visual entre auditorias** e **relatórios padronizados em PDF**.
* **Alertas Plugáveis e Roteamento Granular (`internal/notifier`):**
  * **Discord, Telegram, Webhook genérico e Email (SMTP)** para eventos `down`, `recovery`, `degraded`, `ssl_expiring`, `audit_regression` e envio manual de relatório com **anexo PDF**.
  * Escopo **global**, por **alvos específicos (`target_ids`)** ou por **tags**.
* **Observabilidade, Status Page & MCP (`internal/api`, `internal/mcp`, `internal/web`):**
  * Painel Admin embutido (`/`) com edição completa, **gráfico sparkline de latência**, **barras de uptime de 30 dias** e **diff visual de auditorias**.
  * **Status Page Pública** (`/status-page` e `/status-page/{slug}`) com barras de 30 dias e histórico de incidentes.
  * **Badge SVG embutível** (`/badge/{slug}.svg`) e métricas **Prometheus** (`/metrics`).
  * **Servidor MCP nativo (`POST /mcp`)** protegido por API Key para integração direta com agentes de IA.

---

## 🚀 Quickstart com Docker Compose

1. Copie o arquivo de variáveis de ambiente e ajuste a chave e os dados do banco:

```bash
cp .env.example .env
```

2. Suba o PostgreSQL + Go Ping Go:

```bash
# Usando a imagem publicada em ghcr.io/luw17/go-ping-go:latest
docker compose pull && docker compose up -d

# Ou buildando localmente a partir do código-fonte
docker compose up -d --build
```

3. Acesse:
* **Painel Admin:** `http://localhost:8080/` (informe sua `GOPINGGO_API_KEY`)
* **Status Page Pública:** `http://localhost:8080/status-page`
* **Prometheus Metrics:** `http://localhost:8080/metrics`
* **Healthcheck:** `http://localhost:8080/health`

---

## 💻 Uso via CLI (e CI/CD)

O mesmo binário `gopinggo` roda como servidor ou ferramenta de auditoria no terminal / GitHub Actions:

```bash
# Rodar servidor (aplica migrations automaticamente e inicia API + schedulers + MCP)
gopinggo serve

# Aplicar apenas migrations
gopinggo migrate

# Auditar qualquer URL direto no terminal (sem precisar de banco)
gopinggo audit https://cms.luw17.online
gopinggo audit https://cms.luw17.online --json
gopinggo audit https://cms.luw17.online --pdf relatorio.pdf

# Quality gate para CI/CD (retorna exit code != 0 se falhar)
gopinggo audit https://cms.luw17.online --min-score 85 --fail-on-critical --sitemap-sample 5

# Ver versão
gopinggo version
```

---

## ⚙️ Variáveis de Ambiente

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `GOPINGGO_PORT` | `8080` | Porta exposta no Docker Compose |
| `GOPINGGO_ADDR` | `:8080` | Endereço de bind HTTP |
| `GOPINGGO_API_KEY` | — | Chave de acesso para proteger `/api/v1/*` e `/mcp` |
| `GOPINGGO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `POSTGRES_USER` | `gopinggo` | Usuário do PostgreSQL (Docker Compose) |
| `POSTGRES_PASSWORD` | `gopinggo` | Senha do PostgreSQL (Docker Compose) |
| `POSTGRES_DB` | `gopinggo` | Nome do banco (Docker Compose) |
| `DATABASE_URL` | — | Connection string completa (sobrescreve o Postgres do Compose se apontar para um banco externo) |
| `GOPINGGO_MONITOR_WORKERS` | `10` | Concorrência máxima do worker pool de checagens |
| `GOPINGGO_CHECK_RETENTION_DAYS` | `30` | Dias de retenção do histórico em `checks` |
| `GOPINGGO_SSL_ALERT_DAYS` | `14` | Antecedência (em dias) para alertar vencimento de SSL |
| `GOPINGGO_ALLOW_PRIVATE_NETS` | `false` | Permite monitorar/notificar IPs privados/loopback (desativado por padrão contra SSRF) |
| `GOPINGGO_METRICS_PUBLIC` | `false` | Expõe `/metrics` sem API Key (por padrão exige `GOPINGGO_API_KEY`) |

---

## 🔌 Principais Rotas da API & MCP

* **Públicas:**
  * `GET /health` • `GET /metrics`
  * `GET /status` • `GET /status/{slug}` • `GET /status-page` • `GET /status-page/{slug}`
  * `GET /badge/{slug}.svg`
  * `GET / POST /heartbeat/{token}`
* **Protegidas (`Authorization: Bearer <GOPINGGO_API_KEY>` ou `X-API-Key`):**
  * **MCP Server:** `POST /mcp` (`get_status_summary`, `list_targets`, `get_target`, `create_target`, `list_incidents`, `run_audit`, `list_audits`)
  * **Targets:** `GET / POST /api/v1/targets` • `GET / PUT / DELETE /api/v1/targets/{id}`
  * **Checks & Uptime:** `GET /api/v1/targets/{id}/checks` • `GET /api/v1/targets/{id}/uptime` • `GET /api/v1/targets/{id}/daily-uptime`
  * **Incidentes:** `GET /api/v1/targets/{id}/incidents` • `GET /api/v1/incidents`
  * **Auditorias:** `POST / GET /api/v1/targets/{id}/audits` • `GET /api/v1/audits/{id}` • `GET /api/v1/audits/{id}/diff` • `GET /api/v1/audits/{id}/pdf` • `POST /api/v1/audits/{id}/notify`
  * **Alertas:** `GET / POST /api/v1/alert-channels` • `GET / PUT / DELETE /api/v1/alert-channels/{id}` • `POST /api/v1/alert-channels/{id}/test`

---

> Veja o histórico completo em [ROADMAP.md](ROADMAP.md).
> Parte da família **Go Content Go** • **Go Agents Go** • **Go Ping Go**.
