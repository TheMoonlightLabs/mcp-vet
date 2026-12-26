import { analyzeMcpJson, analyzePackageJson, analyzeSource, computeRiskSummary } from './src/analyzer.mjs';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return Response.json({ status: 'ok', service: 'mcp-vet-api', version: '0.1.0' }, { headers: CORS });
    }

    if (request.method === 'POST' && url.pathname === '/vet') {
      let body;
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: 'Invalid JSON body' }, { status: 400, headers: CORS });
      }
      const findings = [];
      if (typeof body.package_json === 'string') findings.push(...analyzePackageJson(body.package_json));
      if (typeof body.mcp_json === 'string') findings.push(...analyzeMcpJson(body.mcp_json));
      if (Array.isArray(body.files)) {
        for (const f of body.files.slice(0, 20)) {
          if (f && typeof f.name === 'string' && typeof f.content === 'string') {
            if (f.name === 'package.json') findings.push(...analyzePackageJson(f.content));
            else if (f.name === 'mcp.json') findings.push(...analyzeMcpJson(f.content));
            else findings.push(...analyzeSource(f.name, f.content.slice(0, 100000)));
          }
        }
      }
      return Response.json(computeRiskSummary(findings), { headers: CORS });
    }

    return Response.json(
      { service: 'mcp-vet-api', endpoints: ['GET /health', 'POST /vet'] },
      { status: 404, headers: CORS },
    );
  },
};
