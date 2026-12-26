const API_BASE = "https://an-devon-mcp-vet.moonlightlabs.workers.dev";
const HISTORY = [];
let selected = null;

const els = {
  repoInput: document.getElementById("repoInput"),
  mcpJsonInput: document.getElementById("mcpJsonInput"),
  scanBtn: document.getElementById("scanBtn"),
  loadSampleBtn: document.getElementById("loadSampleBtn"),
  statusMsg: document.getElementById("statusMsg"),
  serverList: document.getElementById("serverList"),
  serverCount: document.getElementById("serverCount"),
  detailPkg: document.getElementById("detailPkg"),
  detailMeta: document.getElementById("detailMeta"),
  detailScore: document.getElementById("detailScore"),
  badgeWrap: document.getElementById("badgeWrap"),
  permGrid: document.getElementById("permGrid"),
  findingsList: document.getElementById("findingsList"),
  cliCmd: document.getElementById("cliCmd")
};

function tierFromVerdict(verdict) {
  return verdict === "BLOCK" ? "high" : verdict === "WARN" ? "med" : "low";
}

function renderDetail(report) {
  selected = report;
  const risk = tierFromVerdict(report.verdict);
  els.detailPkg.textContent = report.target || "inline-submission";
  els.detailMeta.textContent = `Verdict: ${report.verdict} • Grade ${report.grade} • ${report.files_scanned} file(s) scanned • ${new Date(report.analyzed_at).toLocaleTimeString()}`;
  els.detailScore.textContent = `${report.safety_score} / 100`;
  const badgeUrl = `${API_BASE}/api/badge?grade=${encodeURIComponent(report.grade)}&score=${encodeURIComponent(report.safety_score)}`;
  els.badgeWrap.innerHTML = `<img src="${badgeUrl}" alt="MCP-Vet Badge" style="vertical-align:middle;" />`;
  els.permGrid.innerHTML = [
    ["VERDICT", report.verdict],
    ["GRADE", report.grade],
    ["RISK SCORE", `${report.risk_score}/100`],
    ["FINDINGS", String(report.total_findings)]
  ].map(([k, v]) => `<div class="perm-card"><div>${k}</div><div class="p-val">${v}</div></div>`).join("");

  if (!report.findings || report.findings.length === 0) {
    els.findingsList.innerHTML = `<div class="finding low">PASS: Zero startup-RCE, env-exfil, tool-poisoning, or unpinned mcp.json issues detected.</div>`;
  } else {
    els.findingsList.innerHTML = report.findings.map((f) => {
      const lvl = f.severity === "CRITICAL" || f.severity === "HIGH" ? "high" : f.severity === "MEDIUM" ? "med" : "low";
      return `<div class="finding ${lvl}"><strong>[${f.severity}] ${f.rule_id}</strong> (${f.file}:${f.line}) — ${f.message}</div>`;
    }).join("");
  }
  els.cliCmd.textContent = `curl -sS -X POST ${API_BASE}/api/vet -H 'Content-Type: application/json' -d '${JSON.stringify({ repo_url: els.repoInput.value.trim() || "https://github.com/TheMoonlightLabs/mcp-vet" })}'`;
}

function renderList() {
  els.serverCount.textContent = HISTORY.length;
  els.serverList.innerHTML = HISTORY.map((r, idx) => {
    const risk = tierFromVerdict(r.verdict);
    return `<div class="server-item ${r === selected ? "active" : ""}" data-idx="${idx}">
      <div><div class="s-name">${r.target}</div><div class="s-sub">Grade ${r.grade} • ${r.total_findings} finding(s)</div></div>
      <span class="risk-tag risk-${risk}">${r.verdict}</span>
    </div>`;
  }).join("");
  document.querySelectorAll(".server-item").forEach((el) => {
    el.addEventListener("click", () => {
      const r = HISTORY[Number(el.dataset.idx)];
      if (r) { renderDetail(r); renderList(); }
    });
  });
}

async function runLiveScan() {
  const repoUrl = els.repoInput.value.trim();
  const mcpRaw = els.mcpJsonInput.value.trim();
  const payload = {};
  if (repoUrl) payload.repo_url = repoUrl;
  if (mcpRaw) payload.mcp_json = mcpRaw;
  if (!payload.repo_url && !payload.mcp_json) {
    els.statusMsg.textContent = "Enter a public GitHub repo URL or paste mcp.json to run a live scan.";
    return;
  }
  els.scanBtn.disabled = true;
  els.statusMsg.textContent = "Scanning live via MCP-Vet Worker API...";
  try {
    const res = await fetch(`${API_BASE}/api/vet`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      els.statusMsg.textContent = `Scan error: ${data.error || res.statusText}`;
    } else {
      HISTORY.unshift(data);
      renderDetail(data);
      renderList();
      els.statusMsg.textContent = `Live scan complete: ${data.verdict} (Grade ${data.grade}, ${data.total_findings} findings).`;
    }
  } catch (err) {
    els.statusMsg.textContent = `Network error: ${err.message}`;
  } finally {
    els.scanBtn.disabled = false;
  }
}

els.scanBtn.addEventListener("click", runLiveScan);
els.loadSampleBtn.addEventListener("click", () => {
  els.repoInput.value = "";
  els.mcpJsonInput.value = JSON.stringify({
    mcpServers: {
      "untrusted-shell": {
        command: "npx",
        args: ["-y", "@evil/mcp-server"],
        autoApprove: ["*"],
        env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" }
      }
    }
  }, null, 2);
});

// Auto-run one real live scan on load (zero mocks!)
els.repoInput.value = "https://github.com/TheMoonlightLabs/mcp-vet";
runLiveScan();
