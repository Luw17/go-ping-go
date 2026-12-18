# Go Ping Go

> **Monitor de Uptime, Saúde Técnica e SEO em Produção — leve, self-hosted e feito em Go.**

**Go Ping Go** nasceu com uma ideia simples: um site pode responder `HTTP 200` e ainda assim estar **quebrado em produção** (um `noindex` esquecido no deploy, um certificado SSL vencendo, headers de segurança ausentes ou uma imagem de OpenGraph quebrada).

Projetado para rodar com consumo mínimo de recursos em uma VPS modesta, ele une **monitoramento contínuo de disponibilidade** com **auditoria técnica, segurança e SEO** em um único binário Go + PostgreSQL.

---

## 🎯 Objetivo do Projeto

* **Self-hosted primeiro:** Subir rapidamente via Docker Compose na própria VPS para monitorar sites, APIs e serviços pessoais ou de clientes.
* **Arquitetura desacoplada:** Núcleo (motor de monitoramento + auditoria + API REST + PostgreSQL) preparado para evoluir o "chassi" no futuro (nova interface, modo público de auditoria ou evolução para SaaS).
* **Eficiência pragmática:** Concorrência nativa em Go para checagens periódicas contínuas sem overhead pesado de RAM/CPU.

---

## 🧩 Funcionalidades Planejadas (V1)

### 1. Monitoramento de Uptime (`monitor`)
* Checagens HTTP periódicas configuráveis por alvo (status code, TTFB/latência).
* Verificação de validade do certificado SSL/TLS.
* Retries antes de confirmar queda (prevenção de falsos positivos).
* Registro de incidentes (início, fim e duração).

### 2. Auditoria Técnica & SEO (`auditor`)
Execução **sob demanda** ou **agendada** (ex.: 1x por dia), cobrindo 3 pilares:
* **Rede & SSL:** cadeia de redirecionamentos (`http → https`, `www`), status HTTP, TLS/validade.
* **Segurança:** headers essenciais (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) e exposição desnecessária de servidor.
* **SEO Técnico & Social:** `<title>`, `<meta description>`, `canonical`, alerta crítico para `noindex`, tags OpenGraph/Twitter Card, `robots.txt` e `sitemap.xml`.
* **Health Score (0–100)** + relatório estruturado (`JSONB` no PostgreSQL) + detecção de regressões em relação à auditoria anterior.

### 3. Alertas (`notifier`)
* Canais plugáveis: **Discord, Telegram, Webhook genérico e Email**.
* Notificações baseadas em mudança de estado (`DOWN`, `RECOVERY`, SSL próximo do vencimento e novas regressões técnicas/SEO) sem spam repetitivo.

### 4. API & Interface Simples (`web`)
* API REST limpa para gerenciamento de alvos, histórico e auditorias.
* Interface leve embutida no binário para visualização rápida do painel e uma **Status Page** pública opcional.

---

## 🛠️ Stack

* **Linguagem:** Go
* **Banco de Dados:** PostgreSQL (com `JSONB` para relatórios de auditoria e histórico de métricas)
* **Deploy:** Docker / Docker Compose (binário único + PostgreSQL)

---

## 🗺️ Próximos Passos

1. Definir a estrutura padrão de diretórios em Go (`cmd/`, `internal/`, `migrations/`, etc.).
2. Modelar o schema inicial do PostgreSQL (`targets`, `checks`, `audits`, `incidents`, `alert_channels`).
3. Subir o ambiente base (`go.mod`, `Dockerfile`, `docker-compose.yml`).
4. Implementar o motor de uptime e o motor de auditoria técnica.
5. Adicionar notificações e interface inicial.

---

> Parte da família **Go Content Go** • **Go Agents Go** • **Go Ping Go**.
