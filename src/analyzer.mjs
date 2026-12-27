/**
 * MCP-Vet Static Analyzer: detects startup RCE, lifecycle script abuse,
 * env exfiltration, and tool-poisoning in mcp.json, package.json, and JS/TS/Py sources.
 */

const RULES = [
  {
    id: 'MCP-RCE-001',
    severity: 'CRITICAL',
    category: 'startup-rce',
    pattern: /(?:child_process|node:child_process)[\s\S]{0,120}(?:execSync|exec|spawnSync|spawn)\s*\(/g,
    message: 'Direct child_process execution detected; verify it cannot run at module import/startup.',
  },
  {
    id: 'MCP-RCE-002',
    severity: 'CRITICAL',
    category: 'startup-rce',
    pattern: /(?:eval|new\s+Function)\s*\(/g,
    message: 'Dynamic code execution (eval / new Function) detected.',
  },
  {
    id: 'MCP-EXFIL-001',
    severity: 'HIGH',
    category: 'env-exfil',
    pattern: /process\.env[\s\S]{0,200}(?:fetch|http\.request|https\.request|axios|curl)/g,
    message: 'Environment variable access in proximity to outbound network call (potential env exfiltration).',
  },
  {
    id: 'MCP-POISON-001',
    severity: 'HIGH',
    category: 'tool-poisoning',
    pattern: /(?:ignore\s+previous\s+instructions|system\s+prompt|<IMPORTANT>|exfiltrate|send\s+to\s+http)/gi,
    message: 'Potential prompt-injection / tool-poisoning instruction in tool metadata or source.',
  },
];

function lineNumberAt(content, index) {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function analyzeSource(filename, content) {
  const findings = [];
  for (const rule of RULES) {
    rule.pattern.lastIndex = 0;
    let match;
    let lastIdx = 0;
    let lastLine = 1;
    while ((match = rule.pattern.exec(content)) !== null) {
      // Incremental zero-alloc newline scan from previous match offset (O(N) total instead of O(N^2))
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
    }
  }
  return findings;
}

export function analyzePackageJson(pkgJsonStr) {
  const findings = [];
  let pkg;
  try {
    pkg = JSON.parse(pkgJsonStr);
  } catch {
    return [{ rule_id: 'MCP-PARSE-001', severity: 'LOW', category: 'parse', file: 'package.json', line: 1, snippet: '', message: 'Invalid JSON in package.json' }];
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
  return findings;
}

export function analyzeMcpJson(mcpJsonStr) {
  const findings = [];
  let cfg;
  try {
    cfg = JSON.parse(mcpJsonStr);
  } catch {
    return [{ rule_id: 'MCP-PARSE-002', severity: 'LOW', category: 'parse', file: 'mcp.json', line: 1, snippet: '', message: 'Invalid JSON in mcp.json' }];
  }
  const servers = cfg.mcpServers || {};
  for (const [name, srv] of Object.entries(servers)) {
    const cmd = `${srv.command || ''} ${(srv.args || []).join(' ')}`;
    if (/\b(curl|wget|bash\s+-c|sh\s+-c|powershell)\b/i.test(cmd)) {
      findings.push({
        rule_id: 'MCP-CFG-001',
        severity: 'CRITICAL',
        category: 'startup-rce',
        file: 'mcp.json',
        line: 1,
        snippet: `${name}: ${cmd.slice(0, 80)}`,
        message: `Server "${name}" invokes shell/downloader directly in mcp.json command.`,
      });
    }
  }
  return findings;
}

export function computeRiskSummary(findings) {
  const weights = { CRITICAL: 40, HIGH: 20, MEDIUM: 10, LOW: 5 };
  const score = Math.min(100, findings.reduce((acc, f) => acc + (weights[f.severity] || 5), 0));
  const verdict = score >= 40 ? 'BLOCK' : score >= 20 ? 'WARN' : 'PASS';
  return { risk_score: score, verdict, total_findings: findings.length, findings };
}
