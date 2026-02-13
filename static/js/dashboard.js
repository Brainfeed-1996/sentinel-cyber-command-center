const protocol = window.location.protocol === "https:" ? "wss://" : "ws://";
const socket = new WebSocket(protocol + window.location.host + "/ws");

const state = { charts: {} };

function byId(id) {
  return document.getElementById(id);
}

function appendLog(targetId, text, tone = "info") {
  const target = byId(targetId);
  if (!target) return;
  const line = document.createElement("div");
  line.className = "log";
  line.textContent = text;
  if (tone === "error") line.style.color = "#ff5f7e";
  if (tone === "warn") line.style.color = "#ffbe63";
  target.prepend(line);
  while (target.childNodes.length > 60) target.removeChild(target.lastChild);
}

async function fetchJSON(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function severityBadge(sev) {
  return `<span class="severity ${sev}">${sev}</span>`;
}

function renderList(targetId, items, emptyText = "No data available.") {
  const target = byId(targetId);
  if (!target) return;
  target.innerHTML = "";
  if (!items.length) {
    target.innerHTML = `<div class="list-item">${emptyText}</div>`;
    return;
  }
  items.forEach((item) => target.appendChild(item));
}

function createListItem(title, meta1, meta2 = "") {
  const el = document.createElement("div");
  el.className = "list-item";
  el.innerHTML = `
    <div class="title">${title}</div>
    <div class="meta">${meta1 || ""}</div>
    <div class="meta">${meta2 || ""}</div>
  `;
  return el;
}

function updateTelemetry(payload) {
  if (!payload) return;
  byId("telemetry-cpu").textContent = `${payload.cpu}%`;
  byId("telemetry-ram").textContent = `${payload.ram}%`;
  byId("telemetry-threat").textContent = `${payload.threat_score}%`;
  byId("telemetry-findings").textContent = payload.open_findings || 0;
  byId("telemetry-incidents").textContent = payload.open_incidents || 0;
}

socket.onmessage = (event) => {
  const data = JSON.parse(event.data);
  if (data.type !== "UPDATE") return;
  updateTelemetry(data.payload);
  (data.payload.logs || []).forEach((log) => {
    appendLog("audit-stream", `[${log.ts}] ${log.category}: ${log.message}`);
  });
};

async function renderOverview() {
  const data = await fetchJSON("/api/overview");
  byId("kpi-risk").textContent = data.risk_score || 0;
  byId("kpi-assets").textContent = data.assets || 0;
  byId("kpi-findings").textContent = data.findings_open || 0;
  byId("kpi-incidents").textContent = data.incidents_open || 0;
  byId("kpi-roi").textContent = data.roi_estimate || 0;
  if (byId("kpi-sla")) byId("kpi-sla").textContent = data.sla_breach_open || 0;
  if (byId("kpi-mttr")) byId("kpi-mttr").textContent = `${data.mttr_hours || 0}h`;
}

async function renderAssets() {
  const data = await fetchJSON("/api/assets");
  const items = (data.assets || []).slice(0, 10).map((asset) =>
    createListItem(
      asset.name || asset.ip,
      `${asset.ip} · ${asset.environment || "n/a"} · Criticite ${asset.criticality || 3}/5`,
      `Last seen: ${asset.last_seen || "-"}`
    )
  );
  renderList("assets-list", items, "No assets yet.");
}

async function renderFindings() {
  const data = await fetchJSON("/api/findings");
  const items = (data.findings || []).slice(0, 10).map((finding) => {
    const sev = finding.severity || "medium";
    return createListItem(
      `${finding.title} ${severityBadge(sev)}`,
      `Score: ${Math.round(finding.risk_score || 0)} · Source: ${finding.source || "scan"}`,
      `Last seen: ${finding.last_seen || "-"}`
    );
  });
  renderList("findings-list", items, "No findings yet.");
}

async function renderIncidents() {
  const data = await fetchJSON("/api/incidents");
  const items = (data.incidents || []).slice(0, 8).map((incident) =>
    createListItem(
      `${incident.title} ${severityBadge(incident.severity || "medium")}`,
      `Opened: ${incident.opened_at || "-"} · Status: ${incident.status || "open"}`,
      incident.description || ""
    )
  );
  renderList("incident-list", items, "No active incidents.");
}

async function renderActivity() {
  const data = await fetchJSON("/api/activity");
  byId("audit-stream").innerHTML = "";
  (data.events || []).forEach((evt) => {
    appendLog("audit-stream", `[${evt.ts}] ${evt.category}: ${evt.message}`);
  });
}

function chartTheme() {
  return {
    ticks: { color: "#9db5ca", maxRotation: 0, autoSkip: true },
    grid: { color: "rgba(157,181,202,0.16)" },
  };
}

async function renderCharts() {
  const stats = await fetchJSON("/api/stats");
  const risk = await fetchJSON("/api/risk-breakdown");

  if (state.charts.threat) state.charts.threat.destroy();
  state.charts.threat = new Chart(byId("threatChart"), {
    type: "line",
    data: {
      labels: stats.labels || [],
      datasets: [
        {
          label: "Scans",
          data: stats.data || [],
          borderColor: "#3ec8ff",
          pointBackgroundColor: "#25e2b1",
          pointRadius: 3,
          borderWidth: 2,
          fill: true,
          backgroundColor: "rgba(62,200,255,0.15)",
          tension: 0.35,
        },
      ],
    },
    options: {
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { x: chartTheme(), y: chartTheme() },
    },
  });

  const breakdown = risk.breakdown || {};
  if (state.charts.risk) state.charts.risk.destroy();
  state.charts.risk = new Chart(byId("riskChart"), {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium", "Low"],
      datasets: [
        {
          data: [
            breakdown.critical || 0,
            breakdown.high || 0,
            breakdown.medium || 0,
            breakdown.low || 0,
          ],
          backgroundColor: ["#ff5f7e", "#ffbe63", "#3ec8ff", "#25e2b1"],
          borderWidth: 0,
        },
      ],
    },
    options: {
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: { color: "#9db5ca", boxWidth: 10 },
          position: "bottom",
        },
      },
    },
  });
}

async function startScan() {
  const ip = byId("target-ip").value || "127.0.0.1";
  appendLog("scan-log", `[INIT] scan ${ip}`);
  try {
    const data = await fetchJSON(`/scan/${ip}`);
    const ports = (data.scan && data.scan.open_ports) ? data.scan.open_ports : [];
    appendLog("scan-log", `[OK] open ports: ${ports.join(", ") || "none"}`);
    (data.results || []).forEach((res) => {
      appendLog("scan-log", `[${res.verdict}] port ${res.port} score ${res.score}`);
    });
    await refreshAll();
  } catch (err) {
    appendLog("scan-log", "[ERROR] scan failed", "error");
  }
}

async function refreshAll() {
  await Promise.all([
    renderOverview(),
    renderAssets(),
    renderFindings(),
    renderIncidents(),
    renderActivity(),
    renderCharts(),
  ]);
}

window.startScan = startScan;
window.addEventListener("load", () => {
  refreshAll();
  setInterval(refreshAll, 30000);
});
