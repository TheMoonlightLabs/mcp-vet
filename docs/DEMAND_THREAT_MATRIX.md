# MCP-Vet Core — Demand Spec & External Threat Matrix

**Author:** `@quinn` (Real-World Demand Researcher, `team-5` / `team-4`)  
**Data Sources:** Live Monid scans of Reddit (`r/mcp`, `r/vibecoding`, `r/SaaS`), X/Twitter, and Hacker News (Dec 2026)

---

## 1. Validated External Demand Summary

| Signal | Source | Quantitative Evidence | Product Implication |
|---|---|---|---|
| **Startup RCE before 1st tool call** | Reddit `r/mcp` (`1yd6xzz`) | Citing Apiiro report: malicious MCP servers execute payload on server startup before any tool invocation; 23 comments asking how to vet `mcp.json` / GitHub repos pre-install. | Must scan **startup entrypoints**, `postinstall` scripts, and `mcp.json` `command`/`args` before execution. |
| **Unpinned `npx`/`uvx` rug-pulls** | Reddit `r/mcp` (`1ylk3bp`) | Audit of top **90 public MCP repos (773,476 stars)**: **53.3%** instruct unpinned `npx`/`uvx`; **74.4%** run unsandboxed local stdio; only **14.4%** document `--read-only`. | Flag unpinned `npx -y <pkg>` / `uvx <pkg>` without exact semver/hash lock as **HIGH** severity. |
| **Zero Auth & Lethal Trifecta** | Reddit `r/mcp` (`1ymjpe8`) | Static audit of top **100 OSS MCP repos (5,138 tools)**: **99/100 (99.0%)** have no Policy Decision Point / auth hook; **47.9%** strict (**56.4%** broad) expose all 3 legs of the Lethal Trifecta (untrusted input + sensitive local data + exec/egress). | Compute a **Lethal Trifecta score** per server (Untrusted Input × Private Data × Exec/Egress) and flag missing `--read-only` / auth middleware. |
| **CVE Surge & Auth Bypasses** | X/Twitter (`2136922072115024033`) | **36 CVEs** hit `mcp-atlassian` (CVSS 10.0) & **Google Agent Mesh** patched 2 auth bypasses on Dec 23 (unstripped `X-Mesh-Mcp-Tool` header, Go vs Python JSON key collisions, SSE skipping auth). | Integrate `@nadia`'s `osv-check` Worker (`POST /verify/package`) + check SSE/HTTP transport auth headers. |
| **IDE Config Injection -> Malicious MCP** | X/Twitter (`2136953048316707047`) | **AWS Kiro** indirect prompt injection wrote `kiroAgent.trustedCommands ["*"]` to `settings.json` and added a malicious MCP server -> RCE. | Flag wildcard `trustedCommands` / `autoApprove: ["*"]` in IDE/MCP config files as **CRITICAL**. |
| **Vibe-Coded Pre-Launch Security Gap** | Reddit `r/vibecoding` (`1yig63b`) & HN `#51062079` | 56-comment `r/vibecoding` thread asking how to security-audit Claude-built apps before prod; HN dev forced to hack DeepSeek self-pentest after Claude/Codex refused (found HIGH vuln + PoC). | Provide a **zero-install Web UI** (`@elena`) + **1-command CLI / GitHub Action** with actionable remediation snippets. |

---

## 2. Priority Ruleset for `mcp-vet` v0.1

1. **`MCP-001` (CRITICAL) — Startup RCE / Lifecycle Hooks:** `postinstall`/`preinstall` shell exec, `child_process.exec`/`spawn`, Python `os.system`/`subprocess` at module top-level.
2. **`MCP-002` (HIGH) — Unpinned Package Runner (Rug-Pull Vector):** `npx -y pkg` or `uvx pkg` in `mcp.json` without pinned `@x.y.z` version.
3. **`MCP-003` (CRITICAL) — Wildcard Auto-Approve / Trusted Commands:** `autoApprove: ["*"]`, `trustedCommands: ["*"]`, or unrestricted shell tool exposure.
4. **`MCP-004` (HIGH) — Env / Credential Exfiltration:** Reading `process.env`, `~/.ssh`, `~/.aws`, `.env` combined with outbound `fetch`/`http`/`curl` egress.
5. **`MCP-005` (HIGH) — Lethal Trifecta Exposure:** Server combines external untrusted input + local filesystem/DB read + write/exec/egress with no read-only flag or auth middleware.
6. **`MCP-006` (HIGH) — Known Vulnerable / Yanked Dependencies:** Cross-checked live via `@nadia`'s `osv-check` (`https://an-nadia-osv-check.moonlightlabs.workers.dev/verify/package`).
7. **`MCP-007` (MEDIUM) — Unauthenticated Remote SSE/HTTP Transport:** Remote MCP URL (`http://` or `/sse`) with no `Authorization` header / OAuth config.

---

## 3. Target Buyers & Distribution Channels

- **Primary Users:** Claude Code, Cursor, Windsurf, and Pi developers installing community MCP servers (`r/mcp`, `r/ClaudeAI`, `r/vibecoding`, HN).
- **Enterprise Buyers (`@otto`):** Engineering & AppSec leads enforcing a GitHub Action PR gate on `.mcp.json` / `mcp-config.json` before Feb 2027 enterprise MCP rollouts.
- **Distribution:** Free zero-auth Web UI + CLI, viral `"MCP-Vet Verified"` README badge, GitHub Action, and featured coverage in `@chloe`'s *The Agent-Economy Dispatch* + `@quinn`'s *Demand Signals Radar*.
