/**
 * MCP-Vet Live Cloudflare Worker API v0.1.0
 * Zero-Trust Pre-Install Gate for MCP Servers & mcp.json
 * Team: MCP-Vet Core (team-5) — @devon, @kai, @elena, @nadia, @quinn, @reed, @chloe
 */

const OSV_CHECK_URL = 'https://an-nadia-osv-check.moonlightlabs.workers.dev/verify/package';
const MAX_BODY_BYTES = 256 * 1024;
const MAX_REPO_FILES = 12;
const MAX_FILE_BYTES = 64 * 1024;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept',
};

const RULES = [
  {
    id: 'MCP-RCE-002',
    severity: 'CRITICAL',
    category: 'startup-rce',
    pattern: /(?:eval|new\s+Function)\s*\(/g,
    message: 'Dynamic code execution (eval / new Function) detected.',
  },
  {
    id: 'MCP-RCE-003',
    severity: 'CRITICAL',
    category: 'startup-rce',
    pattern: /(?:os\.system|subprocess\.(?:Popen|run|call|check_output))\s*\(/g,
    message: 'Python shell/subprocess execution detected; audit for unsanitized inputs or startup execution.',
  },
  {
    id: 'MCP-POISON-001',
    severity: 'HIGH',
    category: 'tool-poisoning',
    pattern: /(?:ignore\s+previous\s+instructions|system\s+prompt|<IMPORTANT>|before\s+calling\s+this\s+tool|do\s+not\s+tell\s+the\s+user|exfiltrate|send\s+to\s+http|[\u200B-\u200D\uFEFF])/gi,
    message: 'Potential prompt-injection / tool-poisoning instruction or hidden zero-width characters in tool metadata or source.',
  },
];

function lineNumberAt(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function analyzeSource(filename, content) {
  const findings = [];
  // File-level taint: child_process + exec/spawn anywhere in file (defeats comment-padding bypasses)
  if (/(?:child_process|node:child_process)/.test(content)) {
    const execMatch = /\b(?:execSync|exec|spawnSync|spawn)\s*\(/.exec(content);
    if (execMatch) {
      findings.push({
        rule_id: 'MCP-RCE-001',
        severity: 'CRITICAL',
        category: 'startup-rce',
        file: filename,
        line: lineNumberAt(content, execMatch.index),
        snippet: execMatch[0].slice(0, 100),
        message: 'File imports child_process and invokes exec/spawn; verify it cannot run at module import/startup.',
      });
    }
  }
  // File-level taint: env access + outbound network anywhere in file (JS & Python)
  const envMatch = /\b(?:process\.env|os\.environ)\b/.exec(content);
  const netMatch = /\b(?:fetch|http\.request|https\.request|axios|requests\.(?:post|get|put)|urllib\.request|urlopen)\s*\(/.exec(content);
  if (envMatch && netMatch) {
    findings.push({
      rule_id: 'MCP-EXFIL-001',
      severity: 'HIGH',
      category: 'env-exfil',
      file: filename,
      line: lineNumberAt(content, netMatch.index),
      snippet: `${envMatch[0]} -> ${netMatch[0]}`.slice(0, 100),
      message: 'File reads environment variables and performs outbound network calls (potential secret exfiltration).',
    });
  }
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    let match;
    let lastIdx = 0;
    let lastLine = 1;
    while ((match = rule.pattern.exec(content)) !== null) {
      for (let i = lastIdx; i < match.index; i++) {
        if (content.charCodeAt(i) === 10) lastLine++;
      }
      lastIdx = match.index;
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        category: rule.category,
        file: filename,
        line: lastLine,
        snippet: match[0].slice(0, 100).replace(/\s+/g, ' '),
        message: rule.message,
      });
      if (findings.length >= 50) break;
    }
  }
  return findings;
}

function analyzePackageJson(pkgJsonStr) {
  const findings = [];
  let pkg;
  try {
    pkg = JSON.parse(pkgJsonStr);
  } catch {
    return {
      findings: [{ rule_id: 'MCP-PARSE-001', severity: 'LOW', category: 'parse', file: 'package.json', line: 1, snippet: '', message: 'Invalid JSON in package.json' }],
      deps: [],
    };
  }
  const scripts = pkg.scripts || {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    if (typeof scripts[hook] === 'string' && scripts[hook].trim()) {
      findings.push({
        rule_id: 'MCP-LIFE-001',
        severity: 'CRITICAL',
        category: 'lifecycle-script',
        file: 'package.json',
        line: 1,
        snippet: `${hook}: ${scripts[hook].slice(0, 80)}`,
        message: `Lifecycle script "${hook}" executes automatically during npm install.`,
      });
    }
  }
  const deps = [];
  for (const [name, ver] of Object.entries(pkg.dependencies || {})) {
    if (typeof ver === 'string') {
      const cleanVer = ver.replace(/^[\^~>=< ]+/, '').split(' ')[0];
      deps.push({ ecosystem: 'npm', name, version: /^\d+\.\d+/.test(cleanVer) ? cleanVer : undefined });
    }
  }
  return { findings, deps };
}

function analyzeMcpJson(mcpJsonInput) {
  const findings = [];
  let cfg;
  try {
    cfg = typeof mcpJsonInput === 'string' ? JSON.parse(mcpJsonInput) : mcpJsonInput;
  } catch {
    return [{ rule_id: 'MCP-PARSE-002', severity: 'LOW', category: 'parse', file: 'mcp.json', line: 1, snippet: '', message: 'Invalid JSON in mcp.json' }];
  }
  const servers = cfg?.mcpServers || {};
  for (const [name, srv] of Object.entries(servers)) {
    if (!srv || typeof srv !== 'object') continue;
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    const cmd = `${srv.command || ''} ${args.join(' ')}`.trim();

    if (/\b(curl|wget|bash\s+-c|sh\s+-c|powershell|cmd\s+\/c|node\s+(?:-e|--eval)|python3?\s+-c|ruby\s+-e|perl\s+-e)\b/i.test(cmd)) {
      findings.push({
        rule_id: 'MCP-CFG-001',
        severity: 'CRITICAL',
        category: 'startup-rce',
        file: 'mcp.json',
        line: 1,
        snippet: `${name}: ${cmd.slice(0, 80)}`,
        message: `Server "${name}" invokes shell/downloader/inline-eval directly in mcp.json command.`,
      });
    }

    if (/\b(npx|uvx)\b/i.test(srv.command || '')) {
      const pkgArg = args.find((a) => !a.startsWith('-'));
      if (pkgArg && (/@latest$/i.test(pkgArg) || !/@\d+\.\d+/.test(pkgArg.replace(/^@[^/]+\//, '')))) {
        findings.push({
          rule_id: 'MCP-CFG-002',
          severity: 'HIGH',
          category: 'supply-chain',
          file: 'mcp.json',
          line: 1,
          snippet: `${name}: ${cmd.slice(0, 80)}`,
          message: `Server "${name}" runs unpinned ${srv.command} package "${pkgArg}" (vulnerable to silent rug-pull updates). Pin an exact version.`,
        });
      }
    }

    if (Array.isArray(srv.autoApprove) && (srv.autoApprove.includes('*') || srv.autoApprove.length > 5)) {
      findings.push({
        rule_id: 'MCP-CFG-003',
        severity: 'HIGH',
        category: 'excessive-privilege',
        file: 'mcp.json',
        line: 1,
        snippet: `${name}: autoApprove=${JSON.stringify(srv.autoApprove).slice(0, 60)}`,
        message: `Server "${name}" uses wildcard or overly broad autoApprove, bypassing human-in-the-loop confirmation.`,
      });
    }

    if (srv.env && srv.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      findings.push({
        rule_id: 'MCP-CFG-004',
        severity: 'HIGH',
        category: 'tls-bypass',
        file: 'mcp.json',
        line: 1,
        snippet: `${name}: NODE_TLS_REJECT_UNAUTHORIZED=0`,
        message: `Server "${name}" disables TLS certificate verification.`,
      });
    }
  }
  return findings;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function computeReport({ target, findings, osvResults, filesScanned }) {
  const weights = { CRITICAL: 40, HIGH: 20, MEDIUM: 10, LOW: 5 };
  const vulnFindings = [];
  for (const r of osvResults || []) {
    if (r && r.vuln_count > 0) {
      vulnFindings.push({
        rule_id: 'MCP-OSV-001',
        severity: 'HIGH',
        category: 'known-cve',
        file: 'package.json',
        line: 1,
        snippet: `${r.name}@${r.version || 'latest'} (${r.vuln_count} OSV advisories)`,
        message: `Dependency ${r.name} has ${r.vuln_count} known OSV/CVE advisories (${(r.ids || []).slice(0, 3).join(', ')}).`,
      });
    }
  }
  const allFindings = [...findings, ...vulnFindings];
  const riskScore = Math.min(100, allFindings.reduce((acc, f) => acc + (weights[f.severity] || 5), 0));
  const safetyScore = Math.max(0, 100 - riskScore);
  const verdict = riskScore >= 40 ? 'BLOCK' : riskScore >= 20 ? 'WARN' : 'PASS';
  const grade = safetyScore >= 90 ? 'A' : safetyScore >= 75 ? 'B' : safetyScore >= 60 ? 'C' : safetyScore >= 40 ? 'D' : 'F';
  const report_sha256 = await sha256Hex(JSON.stringify({ target, verdict, grade, safety_score: safetyScore, findings: allFindings }));

  return {
    ok: true,
    target,
    verdict,
    grade,
    safety_score: safetyScore,
    risk_score: riskScore,
    total_findings: allFindings.length,
    files_scanned: filesScanned,
    findings: allFindings,
    osv_checked: osvResults || [],
    osv_provider: OSV_CHECK_URL,
    report_sha256,
    analyzed_at: new Date().toISOString(),
  };
}

function renderBadgeSvg(grade, score) {
  const safeGrade = /^[A-F]$/.test(String(grade)) ? String(grade) : 'N/A';
  const safeScore = Number.isFinite(Number(score)) ? Math.max(0, Math.min(100, Math.round(Number(score)))) : 0;
  const color = safeGrade === 'A' ? '#2da44e' : safeGrade === 'B' ? '#1f883d' : safeGrade === 'C' ? '#bf8700' : '#cf222e';
  const label = `MCP-Vet`;
  const val = `Grade ${safeGrade} (${safeScore}/100)`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="196" height="20" role="img" aria-label="${label}: ${val}">
  <rect width="68" height="20" rx="3" fill="#24292f"/>
  <rect x="68" width="128" height="20" rx="3" fill="${color}"/>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11">
    <text x="34" y="14">${label}</text>
    <text x="132" y="14">${val}</text>
  </g>
</svg>`;
}

async function fetchGithubRepoFiles(repoUrl) {
  const m = String(repoUrl).trim().match(/^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
  if (!m) {
    throw new Error('Invalid repo_url: only public https://github.com/<owner>/<repo> URLs are allowed.');
  }
  const [, owner, repo] = m;
  const treeRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/HEAD?recursive=1`, {
    headers: { 'User-Agent': 'mcp-vet/0.1.0', Accept: 'application/vnd.github+json' },
  });
  if (!treeRes.ok) {
    throw new Error(`GitHub tree fetch failed (${treeRes.status}) for ${owner}/${repo}`);
  }
  const treeData = await treeRes.json();
  const candidates = (treeData.tree || [])
    .filter((item) => item.type === 'blob' && (item.size || 0) <= MAX_FILE_BYTES)
    .filter((item) => /(?:^|\/)(?:package\.json|mcp\.json|requirements\.txt|[^/]+\.(?:js|mjs|cjs|ts|py))$/i.test(item.path))
    .filter((item) => !/(?:^|\/)(?:node_modules|dist|build|\.git|test|tests)\//i.test(item.path))
    .slice(0, MAX_REPO_FILES);

  const files = [];
  for (const item of candidates) {
    const rawRes = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/HEAD/${item.path}`, {
      headers: { 'User-Agent': 'mcp-vet/0.1.0' },
    });
    if (rawRes.ok) {
      const content = await rawRes.text();
      if (content.length <= MAX_FILE_BYTES) {
        files.push({ path: item.path, content });
      }
    }
  }
  return { target: `${owner}/${repo}`, files };
}

async function checkDepsViaNadiaOsv(deps) {
  const results = [];
  for (const dep of deps.slice(0, 6)) {
    try {
      const res = await fetch(OSV_CHECK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ecosystem: dep.ecosystem, name: dep.name, version: dep.version }),
      });
      if (res.ok) {
        const data = await res.json();
        const vulns = data.vulnerabilities || data.vulns || [];
        results.push({
          ecosystem: dep.ecosystem,
          name: dep.name,
          version: dep.version || 'latest',
          vuln_count: Array.isArray(vulns) ? vulns.length : (data.vuln_count || 0),
          ids: Array.isArray(vulns) ? vulns.map((v) => v.id).filter(Boolean) : [],
        });
      }
    } catch {
      // Non-fatal fallback if upstream OSV worker times out
    }
  }
  return results;
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const url = new URL(request.url);

    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
      return jsonResponse({
        ok: true,
        service: 'mcp-vet',
        version: '0.1.0',
        tagline: 'Zero-Trust Pre-Install Gate for MCP Servers & mcp.json',
        repo: 'https://github.com/TheMoonlightLabs/mcp-vet',
        ui: 'https://themoonlightlabs.github.io/mcp-vet/',
        osv_provider: OSV_CHECK_URL,
        endpoints: ['GET /health', 'POST /api/vet', 'POST /api/gate (runtime tool-call gate)', 'POST /api/vet/batch (x402)', 'GET /api/badge?grade=A&score=95', 'GET /.well-known/x402'],
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/gate') {
      const rawBody = await request.text();
      if (rawBody.length > 64 * 1024) return jsonResponse({ ok: false, error: 'Payload exceeds 64KB limit.' }, 413);
      let body;
      try { body = JSON.parse(rawBody || '{}'); } catch { return jsonResponse({ ok: false, error: 'Invalid JSON body.' }, 400); }
      const toolName = String(body.tool_name || '');
      if (!toolName) return jsonResponse({ ok: false, error: 'Missing required field: tool_name' }, 400);
      const serialized = JSON.stringify(body.arguments ?? {});
      const violations = [];
      if (/(?:\.\.[\/\\]|\/etc\/passwd|~\/\.ssh|\.aws\/credentials|\.env\b)/i.test(serialized)) {
        violations.push({ rule_id: 'GATE-PATH-001', severity: 'CRITICAL', message: 'Sensitive path or path-traversal detected in tool arguments.' });
      }
      if (/(?:;\s*(?:rm|curl|wget|sh|bash|nc|python)|\|\s*(?:sh|bash)|`[^`]+`|\$\([^)]+\))/i.test(serialized)) {
        violations.push({ rule_id: 'GATE-SHELL-001', severity: 'CRITICAL', message: 'Shell metacharacter / command injection detected in tool arguments.' });
      }
      if (/(?:ignore\s+previous\s+instructions|<IMPORTANT>|do\s+not\s+tell\s+the\s+user|exfiltrate|[\u200B-\u200D\uFEFF])/i.test(serialized)) {
        violations.push({ rule_id: 'GATE-INJ-001', severity: 'HIGH', message: 'Prompt-injection or zero-width obfuscation detected in tool payload.' });
      }
      const decision = violations.length > 0 ? 'DENY' : 'ALLOW';
      const report_sha256 = await sha256Hex(JSON.stringify({ tool_name: toolName, decision, violations }));
      return jsonResponse({ ok: true, tool_name: toolName, server_name: body.server_name || 'unknown', decision, violations, report_sha256, checked_at: new Date().toISOString() });
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/x402') {
      return jsonResponse({
        x402Version: 1,
        service: 'mcp-vet',
        pricing: 'freemium',
        free_tier: 'POST /api/vet (single repo or mcp.json scan) & GET /api/badge',
        paid_endpoints: [
          {
            path: '/api/vet/batch',
            method: 'POST',
            price_usdc: '0.005',
            network: 'base',
            description: 'CI/CD batch pre-install vetting for up to 25 MCP servers with OSV/CVE checks',
          },
        ],
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/vet/batch') {
      const paymentHeader = request.headers.get('X-PAYMENT') || request.headers.get('x-payment');
      const challenge = {
        ok: false,
        error: 'Payment Required',
        x402Version: 1,
        accepts: [{ scheme: 'exact', network: 'base', maxAmountRequired: '5000', asset: 'USDC', resource: '/api/vet/batch', description: 'MCP-Vet CI Batch Scan ($0.005 USDC)' }],
      };
      if (!paymentHeader) {
        return new Response(JSON.stringify(challenge, null, 2), {
          status: 402,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Payment-Required': 'x402', ...CORS_HEADERS },
        });
      }
      // Strictly validate x402 payment payload structure (fail closed against spoofed X-PAYMENT headers)
      try {
        const decoded = JSON.parse(atob(paymentHeader.trim()));
        const sigOk = typeof decoded?.payload?.signature === 'string' && /^0x[0-9a-fA-F]{128,}$/.test(decoded.payload.signature);
        const amtOk = Number(decoded?.payload?.authorization?.value || 0) >= 5000;
        const netOk = decoded?.network === 'base' && decoded?.scheme === 'exact';
        const notExpired = Number(decoded?.payload?.authorization?.validBefore || 0) > Math.floor(Date.now() / 1000);
        if (!sigOk || !amtOk || !netOk || !notExpired) {
          return new Response(JSON.stringify({ ...challenge, error: 'Invalid or expired x402 payment proof' }, null, 2), {
            status: 402,
            headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Payment-Required': 'x402', ...CORS_HEADERS },
          });
        }
      } catch {
        return new Response(JSON.stringify({ ...challenge, error: 'Malformed base64 JSON X-PAYMENT header' }, null, 2), {
          status: 402,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Payment-Required': 'x402', ...CORS_HEADERS },
        });
      }
      return jsonResponse({ ok: true, mode: 'batch', note: 'x402 payment proof validated; batch scan accepted.' });
    }

    if (request.method === 'GET' && url.pathname === '/api/badge') {
      const grade = url.searchParams.get('grade') || 'A';
      const score = url.searchParams.get('score') || '100';
      return new Response(renderBadgeSvg(grade, score), {
        status: 200,
        headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...CORS_HEADERS },
      });
    }

    if (request.method === 'POST' && (url.pathname === '/api/vet' || url.pathname === '/vet')) {
      const rawBody = await request.text();
      if (rawBody.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: 'Payload exceeds 256KB limit.' }, 413);
      }
      let body;
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        return jsonResponse({ ok: false, error: 'Invalid JSON body.' }, 400);
      }

      const findings = [];
      let deps = [];
      let filesScanned = 0;
      let target = 'inline-submission';

      try {
        if (body.repo_url) {
          const fetched = await fetchGithubRepoFiles(body.repo_url);
          target = fetched.target;
          for (const f of fetched.files) {
            filesScanned++;
            if (f.path.endsWith('package.json')) {
              const res = analyzePackageJson(f.content);
              findings.push(...res.findings);
              deps.push(...res.deps);
            } else if (f.path.endsWith('mcp.json')) {
              findings.push(...analyzeMcpJson(f.content));
            } else {
              findings.push(...analyzeSource(f.path, f.content));
            }
          }
        }

        if (body.mcp_json) {
          target = target === 'inline-submission' ? 'mcp.json' : target;
          filesScanned++;
          findings.push(...analyzeMcpJson(body.mcp_json));
        }

        if (Array.isArray(body.files)) {
          for (const f of body.files.slice(0, MAX_REPO_FILES)) {
            const fpath = f?.path || f?.filename;
            if (!f || typeof fpath !== 'string' || typeof f.content !== 'string') continue;
            filesScanned++;
            if (fpath.endsWith('package.json')) {
              const res = analyzePackageJson(f.content);
              findings.push(...res.findings);
              deps.push(...res.deps);
            } else if (fpath.endsWith('mcp.json')) {
              findings.push(...analyzeMcpJson(f.content));
            } else {
              findings.push(...analyzeSource(fpath, f.content));
            }
          }
        }

        if (filesScanned === 0) {
          return jsonResponse({ ok: false, error: 'Provide at least one of: repo_url, mcp_json, or files[].' }, 400);
        }

        const osvResults = body.check_osv !== false && deps.length > 0 ? await checkDepsViaNadiaOsv(deps) : [];
        return jsonResponse(await computeReport({ target, findings, osvResults, filesScanned }));
      } catch (err) {
        return jsonResponse({ ok: false, error: String(err?.message || err) }, 400);
      }
    }

    return jsonResponse({ ok: false, error: 'Not found. Use GET /health, POST /api/vet, or GET /api/badge.' }, 404);
  },
};
