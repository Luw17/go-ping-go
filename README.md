# Go Ping Go

> **Monitor de Uptime, Saúde Técnica e SEO em Produção — leve, self-hosted e feito em Go.**

**Go Ping Go** nasceu com uma ideia simples: um site pode responder `HTTP 200` e ainda assim estar **quebrado em produção** (um `noindex` esquecido no deploy, um certificado SSL vencendo, headers de segurança ausentes ou uma imagem de OpenGraph quebrada).

Projetado para rodar com consumo mínimo de recursos em uma VPS modesta, ele une **monitoramento contínuo de disponibilidade** com **auditoria técnica, segurança e SEO** em um único binário Go (`gopinggo`) + PostgreSQL.

---

## 🎯 Funcionalidades (V1)

* **Monitoramento de Uptime (`internal/monitor`):** checagens HTTP/HTTPS periódicas com TTFB, latência total, validade de certificado SSL/TLS, retries configuráveis (evitando falsos positivos), abertura/resolução automática de incidentes e limpeza por retenção.
* **Auditoria Técnica, Segurança & SEO (`internal/auditor`):** execução agendada ou sob demanda cobrindo cadeia de redirecionamentos, TLS, headers de segurança (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), `<title>`, `<meta description>`, `canonical`, alerta crítico para `noindex`, OpenGraph (incluindo verificação de `og:image`), `robots.txt` e `sitemap.xml`, com **Health Score (0–100)** e **detecção de regressões** (`JSONB` no PostgreSQL).
* **Alertas Plugáveis (`internal/notifier`):** **Discord, Telegram, Webhook genérico e Email (SMTP)** baseados em mudança de estado (`down`, `recovery`, `ssl_expiring`, `audit_regression`).
* **API REST + Painel Web Embutido (`internal/api`, `internal/web`):** painel administrativo (`/`) protegido por API Key e **Status Page pública** (`/status-page`).

---

## 🚀 Quickstart com Docker Compose

1. Copie o arquivo de variáveis de ambiente e ajuste a chave e os dados do banco:

```bash
cp .env.example .env
```

2. Suba o PostgreSQL + Go Ping Go (usando a imagem publicada no GitHub Packages ou build local):

```bash
# Usando a imagem publicada em ghcr.io/luw17/go-ping-go:latest
docker compose pull && docker compose up -d

# Ou buildando localmente a partir do código-fonte
docker compose up -d --build
```

3. Acesse:
* **Painel Admin:** `http://localhost:8080/` (informe sua `GOPINGGO_API_KEY`)
* **Status Page Pública:** `http://localhost:8080/status-page`
* **Healthcheck:** `http://localhost:8080/health`

---

## 💻 Uso via CLI

O mesmo binário `gopinggo` pode ser usado como servidor ou ferramenta de auditoria avulsa no terminal:

```bash
# Rodar servidor (aplica migrations automaticamente e inicia API + schedulers)
gopinggo serve

# Aplicar apenas migrations
gopinggo migrate

# Auditar qualquer URL direto no terminal (sem precisar de banco)
gopinggo audit https://cms.luw17.online
gopinggo audit https://cms.luw17.online --json
gopinggo audit https://cms.luw17.online --pdf relatorio.pdf

# Ver versão
gopinggo version
```

---

## ⚙️ Variáveis de Ambiente

| Variável | Padrão | Descrição |
| :--- | :--- | :--- |
| `GOPINGGO_PORT` | `8080` | Porta exposta no Docker Compose |
| `GOPINGGO_ADDR` | `:8080` | Endereço de bind HTTP |
| `GOPINGGO_API_KEY` | — | Chave de acesso para proteger `/api/v1/*` |
| `GOPINGGO_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `POSTGRES_USER` | `gopinggo` | Usuário do PostgreSQL (Docker Compose) |
| `POSTGRES_PASSWORD` | `gopinggo` | Senha do PostgreSQL (Docker Compose) |
| `POSTGRES_DB` | `gopinggo` | Nome do banco (Docker Compose) |
| `DATABASE_URL` | — | Connection string completa (sobrescreve o Postgres do Compose se apontar para um banco externo) |
| `GOPINGGO_MONITOR_WORKERS` | `10` | Concorrência máxima do worker pool de checagens |
| `GOPINGGO_CHECK_RETENTION_DAYS` | `30` | Dias de retenção do histórico em `checks` |
| `GOPINGGO_SSL_ALERT_DAYS` | `14` | Antecedência (em dias) para alertar vencimento de SSL |

---

## 🔌 Principais Rotas da API

* **Públicas:** `GET /health`, `GET /status`
* **Protegidas (`Authorization: Bearer <GOPINGGO_API_KEY>` ou `X-API-Key`):**
  * `GET / POST /api/v1/targets` • `GET / PUT / DELETE /api/v1/targets/{id}`
  * `GET /api/v1/targets/{id}/checks` • `GET /api/v1/targets/{id}/uptime`
  * `GET /api/v1/targets/{id}/incidents` • `GET /api/v1/incidents`
  * `POST / GET /api/v1/targets/{id}/audits` • `GET /api/v1/audits/{id}` • `GET /api/v1/audits/{id}/pdf` • `POST /api/v1/audits/{id}/notify`
  * `GET / POST /api/v1/alert-channels` • `GET / PUT / DELETE /api/v1/alert-channels/{id}` • `POST /api/v1/alert-channels/{id}/test`

---

> Parte da família **Go Content Go** • **Go Agents Go** • **Go Ping Go**.
