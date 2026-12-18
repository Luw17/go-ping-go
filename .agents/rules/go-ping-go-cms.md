---
trigger: always_on
---

# Regra do Blog / CMS do Go Ping Go

- Neste projeto (`go-ping-go`), utilize **exclusivamente** o servidor MCP `go-ping-go` (`https://gpg.luw17.online/mcp`) para criar, editar e gerenciar conteúdos, categorias, layouts e configurações do site/blog do projeto.
- **Nunca** utilize os servidores MCP `go-content-go` (`cms.luw17.online`) ou `go-agents-go` (`gag.luw17.online`) para publicar ou alterar conteúdos relacionados ao `go-ping-go`.
- As credenciais (API key) ficam armazenadas exclusivamente na configuração global (`~/.gemini/config/mcp_config.json`) e não devem ser commitadas neste repositório.
