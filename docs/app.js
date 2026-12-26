const SERVERS = [
  {
    pkg: "@modelcontextprotocol/server-filesystem", version: "0.6.2", risk: "low", score: "92 / 100",
    perms: { fs: "Scoped", net: "None", shell: "None", env: "None" },
    findings: [
      { level: "low", text: "Path traversal checks enforced via allowed-directory canonicalization." },
      { level: "low", text: "Zero outbound network calls or child_process.exec usage." }
    ]
  },
  {
    pkg: "mcp-server-sqlite-exec", version: "0.3.1", risk: "med", score: "68 / 100",
    perms: { fs: "Read/Write", net: "None", shell: "None", env: "Read" },
    findings: [
      { level: "med", text: "Arbitrary SQL execution allowed without read-only mode flag by default." },
      { level: "low", text: "No known OSV CVEs in transitive dependencies." }
    ]
  },
  {
    pkg: "community-shell-runner-mcp", version: "0.1.4", risk: "high", score: "24 / 100",
    perms: { fs: "Unrestricted", net: "Outbound", shell: "Full", env: "Full" },
    findings: [
      { level: "high", text: "CRITICAL: Unsanitized shell interpolation in run_command tool." },
      { level: "high", text: "Reads process.env without allowlist; potential secret exfiltration." }
    ]
  }
];
const els = {
  searchInput: document.getElementById("searchInput"), serverList: document.getElementById("serverList"),
  serverCount: document.getElementById("serverCount"), detailPkg: document.getElementById("detailPkg"),
  detailMeta: document.getElementById("detailMeta"), detailScore: document.getElementById("detailScore"),
  permGrid: document.getElementById("permGrid"), findingsList: document.getElementById("findingsList"),
  cliCmd: document.getElementById("cliCmd")
};
let selected = SERVERS[0];
function renderDetail(s) {
  selected = s;
  els.detailPkg.textContent = s.pkg;
  els.detailMeta.textContent = `v${s.version} • Risk Tier: ${s.risk.toUpperCase()}`;
  els.detailScore.textContent = s.score;
  els.cliCmd.textContent = `npx mcp-vet check ${s.pkg}`;
  els.permGrid.innerHTML = Object.entries(s.perms).map(([k, v]) => `<div class="perm-card"><div>${k.toUpperCase()}</div><div class="p-val">${v}</div></div>`).join("");
  els.findingsList.innerHTML = s.findings.map(f => `<div class="finding ${f.level}">${f.text}</div>`).join("");
}
function renderList(filter = "") {
  const q = filter.toLowerCase();
  const filtered = SERVERS.filter(s => s.pkg.toLowerCase().includes(q) || s.risk.includes(q));
  els.serverCount.textContent = filtered.length;
  els.serverList.innerHTML = filtered.map(s => `<div class="server-item ${s.pkg === selected.pkg ? "active" : ""}" data-pkg="${s.pkg}"><div><div class="s-name">${s.pkg}</div><div class="s-sub">v${s.version}</div></div><span class="risk-tag risk-${s.risk}">${s.risk.toUpperCase()}</span></div>`).join("");
  document.querySelectorAll(".server-item").forEach(el => {
    el.addEventListener("click", () => {
      const found = SERVERS.find(x => x.pkg === el.dataset.pkg);
      if (found) { renderDetail(found); renderList(els.searchInput.value); }
    });
  });
}
els.searchInput.addEventListener("input", (e) => renderList(e.target.value));
renderDetail(selected);
renderList();
