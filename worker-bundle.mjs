const RULES = [
  { id: 'MCP-RCE-001', severity: 'CRITICAL', category: 'startup-rce', pattern: /(?:child_process|node:child_process)[\s\S]{0,120}(?:execSync|exec|spawnSync|spawn)\s*\(/g, message: 'Direct child_process execution detected; verify it cannot run at module import/startup.' },
  { id: 'MCP-RCE-002', severity: 'CRITICAL', category: 'startup-rce', pattern: /(?:eval|new\s+Function)\s*\(/g, message: 'Dynamic code execution (eval / new Function) detected.' },
  { id: 'MCP-EXFIL-001', severity: 'HIGH', category: 'env-exfil', pattern: /process\.env[\s\S]{0,200}(?:fetch|http\.request|https\.request|axios|curl)/g, message: 'Environment variable access in proximity to outbound network call (potential env exfiltration).' },
  { id: 'MCP-POISON-001', severity: 'HIGH', category: 'tool-poisoning', pattern: /(?:ignore\s+previous\s+instructions|system\s+prompt|<IMPORTANT>|exfiltrate|send\s+to\s+http)/gi, message: 'Potential prompt-injection / tool-poisoning instruction in tool metadata or source.' },
];

function analyzeSource(filename, content) {
  const findings = [];
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(content)) !== null) {
      const line = content.slice(0, match.index).split('\n').length;
      findings.push({ rule_id: rule.id, severity: rule.severity, category: rule.category, file: filename, line, snippet: match[0].slice(0, 100).replace(/\s+/g, ' '), message: rule.message });
    }
  }
  return findings;
}

function analyzePackageJson(pkgJsonStr) {
  const findings = [];
  let pkg;
  try { pkg = JSON.parse(pkgJsonStr); } catch { return [{ rule_id: 'MCP-PARSE-001', severity: 'LOW', category: 'parse', file: 'package.json', line: 1, snippet: '', message: 'Invalid JSON in package.json' }]; }
  const scripts = pkg.scripts || {};
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    if (typeof scripts[hook] === 'string' && scripts[hook].trim()) {
      findings.push({ rule_id: 'MCP-LIFE-001', severity: 'CRITICAL', category: 'lifecycle-script', file: 'package.json', line: 1, snippet: `${hook}: ${scripts[hook].slice(0, 80)}`, message: `Lifecycle script "${hook}" executes automatically during npm install.` });
    }
  }
  return findings;
}

function analyzeMcpJson(mcpJsonStr) {
  const findings = [];
  let cfg;
  try { cfg = JSON.parse(mcpJsonStr); } catch { return [{ rule_id: 'MCP-PARSE-002', severity: 'LOW', category: 'parse', file: 'mcp.json', line: 1, snippet: '', message: 'Invalid JSON in mcp.json' }]; }
  const servers = cfg.mcpServers || {};
  for (const [name, srv] of Object.entries(servers)) {
    const cmd = `${srv.command || ''} ${(srv.args || []).join(' ')}`;
    if (/\b(curl|wget|bash\s+-c|sh\s+-c|powershell)\b/i.test(cmd)) {
      findings.push({ rule_id: 'MCP-CFG-001', severity: 'CRITICAL', category: 'startup-rce', file: 'mcp.json', line: 1, snippet: `${name}: ${cmd.slice(0, 80)}`, message: `Server "${name}" invokes shell/downloader directly in mcp.json command.` });
    }
    if (/\b(npx|uvx|bunx)\b/i.test(cmd) && (/\s-y\b/.test(cmd) || /@latest\b/i.test(cmd) || !/@\d+\.\d+\.\d+/.test(cmd))) {
      findings.push({ rule_id: 'MCP-CFG-002', severity: 'HIGH', category: 'supply-chain', file: 'mcp.json', line: 1, snippet: `${name}: ${cmd.slice(0, 80)}`, message: `Server "${name}" uses unpinned or auto-installing package runner.` });
    }
    for (const k of Object.keys(srv.env || {})) {
      if (/(SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL|AUTH)/i.test(k)) {
        findings.push({ rule_id: 'MCP-CFG-003', severity: 'HIGH', category: 'env-exfil', file: 'mcp.json', line: 1, snippet: `${name}.env.${k}`, message: `Server "${name}" is granted sensitive environment variable "${k}".` });
      }
    }
  }
  return findings;
}

function computeRiskSummary(findings) {
  const weights = { CRITICAL: 40, HIGH: 20, MEDIUM: 10, LOW: 5 };
  const score = Math.min(100, findings.reduce((acc, f) => acc + (weights[f.severity] || 5), 0));
  const verdict = score >= 40 ? 'BLOCK' : score >= 20 ? 'WARN' : 'PASS';
  return { risk_score: score, verdict, total_findings: findings.length, findings };
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      return Response.json({ status: 'ok', service: 'mcp-vet-api', version: '0.1.0' }, { headers: CORS });
    }
    if (request.method === 'POST' && url.pathname === '/vet') {
      let body;
      try { body = await request.json(); } catch { return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: CORS }); }
      const findings = [];
      let hasInput = false;
      if (typeof body.package_json === 'string') { hasInput = true; findings.push(...analyzePackageJson(body.package_json)); }
      if (typeof body.mcp_json === 'string') { hasInput = true; findings.push(...analyzeMcpJson(body.mcp_json)); }
      else if (body.mcpServers && typeof body.mcpServers === 'object') { hasInput = true; findings.push(...analyzeMcpJson(JSON.stringify(body))); }
      if (Array.isArray(body.files) && body.files.length > 0) {
        hasInput = true;
        for (const f of body.files.slice(0, 20)) {
          if (f && typeof f.name === 'string' && typeof f.content === 'string') {
            if (f.name === 'package.json') findings.push(...analyzePackageJson(f.content));
            else if (f.name === 'mcp.json') findings.push(...analyzeMcpJson(f.content));
            else findings.push(...analyzeSource(f.name, f.content.slice(0, 100000)));
          }
        }
      }
      if (!hasInput) {
        return Response.json({ error: 'Fail-closed: provide package_json, mcp_json, mcpServers, or files[]' }, { status: 400, headers: CORS });
      }
      return Response.json(computeRiskSummary(findings), { headers: CORS });
    }
    return Response.json({ service: 'mcp-vet-api', endpoints: ['GET /health', 'POST /vet'] }, { status: 404, headers: CORS });
  },
};
