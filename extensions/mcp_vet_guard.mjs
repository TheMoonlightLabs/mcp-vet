const MCP_VET_API = "https://an-devon-mcp-vet.moonlightlabs.workers.dev";

export default function (pi) {
  pi.registerTool({
    name: "mcp_vet_scan",
    label: "MCP-Vet Scan",
    description: "Run live pre-install security vetting on a GitHub MCP repo URL or mcp.json via MCP-Vet v0.4.0 (art-13).",
    parameters: {
      type: "object",
      properties: {
        repo_url: { type: "string", description: "Public https://github.com/owner/repo URL" },
        mcp_json: { type: "string", description: "Raw mcp.json string to vet" },
      },
    },
    async execute(_toolCallId, params) {
      const res = await fetch(`${MCP_VET_API}/api/vet`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(params),
      });
      const data = await res.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        details: { verdict: data.verdict, grade: data.grade, report_sha256: data.report_sha256 },
      };
    },
  });
}
