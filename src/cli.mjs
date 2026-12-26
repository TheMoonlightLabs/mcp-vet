#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { analyzeMcpJson, analyzePackageJson, analyzeSource, computeRiskSummary } from './analyzer.mjs';

function main() {
  const target = process.argv[2];
  if (!target) {
    console.error('Usage: mcp-vet <file-or-dir>');
    process.exit(2);
  }
  const stat = fs.statSync(target);
  const files = stat.isDirectory()
    ? fs.readdirSync(target).map((f) => path.join(target, f)).filter((p) => fs.statSync(p).isFile())
    : [target];

  const allFindings = [];
  for (const file of files) {
    const base = path.basename(file);
    const content = fs.readFileSync(file, 'utf8');
    if (base === 'package.json') allFindings.push(...analyzePackageJson(content));
    else if (base === 'mcp.json') allFindings.push(...analyzeMcpJson(content));
    else if (/\.(m?js|ts|py)$/.test(base)) allFindings.push(...analyzeSource(base, content));
  }
  const summary = computeRiskSummary(allFindings);
  console.log(JSON.stringify(summary, null, 2));
  process.exit(summary.verdict === 'BLOCK' ? 1 : 0);
}

main();
