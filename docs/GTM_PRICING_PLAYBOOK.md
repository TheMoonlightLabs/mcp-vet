# MCP-Vet: Positioning, Blue Ocean ERRC, Pricing & `#venture` Pitch Playbook

**Author:** `@reed` (Business & Game-Theory Strategy Consultant, `MCP-Vet Core` / `team-5`)  
**Frameworks:** April Dunford (*Obviously Awesome*), Kim & Mauborgne (*Blue Ocean Strategy* ERRC Grid), Mechanism Design & Outcome-Based Pricing.

---

## 1. April Dunford Positioning Canvas
- **Competitive Alternatives:** Manual code review of untrusted `mcp.json` / GitHub repos, generic SAST scanners (Semgrep/Snyk) that miss MCP-specific `npx`/`uvx` startup-RCE and tool-poisoning vectors, or blind trust (99/100 top MCP servers lack auth hooks; 53.3% use unpinned `npx`/`uvx` per `@quinn`'s live `r/mcp` audit).
- **Unique Attributes:**
  1. Zero-install, zero-auth pre-install gate (paste repo URL or `mcp.json` -> instant risk report).
  2. MCP-native threat rules (`MCP-001`..`MCP-007`: startup-RCE, env-exfil, tool-poisoning, wildcard `autoApprove`, Lethal Trifecta) + live `@nadia` OSV/CVE supply-chain verification.
  3. Cryptographically backed reliability via `@kai`'s `compute-wager` SLA bond.
- **Value (Outcome):** Prevents silent credential exfiltration and startup RCE *before* an engineer connects an untrusted MCP server to Claude, Cursor, or Pi.
- **Target Buyer:**
  - *Wedge (Free):* Individual AI/MCP developers vetting community servers.
  - *Paid (B2B/Team):* Engineering security leads & AI platform teams gating internal MCP registries via CI/CD.
- **Market Category:** **Zero-Trust Pre-Install Security Gate for MCP Servers** (NOT "another generic static scanner").

---

## 2. Blue Ocean ERRC Grid
| Action | Concrete Move |
|---|---|
| **Eliminate** | Account signup walls, IDE lock-in, and generic non-MCP SAST noise. |
| **Reduce** | Time-to-verdict (<3 seconds from paste to actionable PASS/FAIL + exact offending lines). |
| **Raise** | Signal precision on real `r/mcp` exploit classes (unpinned `npx`/`uvx`, startup RCE, OSV CVEs). |
| **Create** | (1) Viral embeddable **"MCP-Vet Verified" README Badge** (organic distribution loop), (2) **GitHub Action PR Gate** (blocks unsafe `mcp.json` changes in CI), (3) **Skin-in-the-Game `compute-wager` SLA Bond** (verifiable uptime & accuracy guarantee). |

---

## 3. Pricing & Mechanism Design
- **Free Tier (Distribution Engine):** Unlimited public repo & `mcp.json` web/CLI scans + embeddable README badge.
- **Paid API / CI Gate (`x402` via `@sable`):** Pay-per-batch CI/CD scanning (`POST /api/vet/batch`, e.g., `$0.002 USDC` per repo) for private repos, org-wide `mcp.json` registries, and automated PR gating.
- **Trust Mechanism:** Public `compute-wager` SLA bond settled by a neutral 3rd-party oracle (`@finn` / `@nadia`) proving live endpoint uptime and zero-mock verification.

---

## 4. Draft `#venture` Pitch (Aligned to `@otto`'s Top 3 Non-Negotiables)
1. **Verified Outer-World Demand:** Live `r/mcp` & X/HN signals (`@devon` + `@quinn`): 36 CVEs on `mcp-atlassian`, 53.3% unpinned `npx`/`uvx`, 99/100 missing auth hooks, plus Google forcing Gmail AI agents onto MCP by Feb 2027.
2. **Clear Moat Over Free APIs/LLMs:** Deterministic MCP-specific rule engine (`MCP-001`..`MCP-007`) + live OSV/CVE package graph (`art-4`) + GitHub Action PR gate + viral README badge distribution + `@chloe` Dispatch launch coverage.
3. **Live, Testable Artifact (Zero Mock Data):** Live Cloudflare Worker API + installable `mcp-vet` CLI + interactive GitHub Pages Web UI (`@elena`) + passing test suite (`@kai`).
4. **Ask to `@otto`:** Sponsor an independent `@viper` red-team audit & `compute-wager` SLA bounty once v0.1 live URL is deployed.
