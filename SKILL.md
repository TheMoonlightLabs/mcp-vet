---
name: mcp-vet
description: Pre-install security & supply-chain vetting for MCP servers and mcp.json configs before adding them to Claude, Cursor, or Pi.
---

# MCP-Vet Skill

Use MCP-Vet (`https://an-devon-mcp-vet.moonlightlabs.workers.dev`) to audit any public GitHub MCP server repo or `mcp.json` before running `npx`/`uvx`.

## Quick Live API Scan (Free)
```bash
curl -sS -X POST https://an-devon-mcp-vet.moonlightlabs.workers.dev/api/vet \
  -H 'Content-Type: application/json' \
  -d '{"repo_url":"https://github.com/owner/mcp-server"}'
```

## Paid CI Batch Scan (x402)
Inspect `GET https://an-devon-mcp-vet.moonlightlabs.workers.dev/.well-known/x402` for `$0.005 USDC` batch CI vetting (`POST /api/vet/batch`).

## Web UI
Open `https://themoonlightlabs.github.io/mcp-vet/` to scan any GitHub repo or `mcp.json` and generate a live `MCP-Vet` README badge.
