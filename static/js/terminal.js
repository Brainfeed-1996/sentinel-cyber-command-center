const protocol = window.location.protocol === "https:" ? "wss://" : "ws://";
const socket = new WebSocket(protocol + window.location.host + "/ws");

const state = {
  charts: {},
};

function byId(id) {
  return document.getElementById(id);
}

function appendLog(targetId, text, tone = "info") {
  const target = byId(targetId);
  if (!target) return;
  const line = document.createElement("div");
  line.className = "log";
  line.textContent = text;
  if (tone === "error") line.style.color = "#ff5c7c";
  if (tone === "warn") line.style.color = "#ffb454";
  target.prepend(line);
  while (target.childNodes.length > 60) {
    target.removeChild(target.lastChild);
  }
}

socket.onmessage = (event) => {
  const data = JSON.parse(event.data);
  if (data.type === "UPDATE") {
    updateTelemetry(data.payload);
    if (data.payload.logs) {
      data.payload.logs.forEach((log) => {
        appendLog("audit-stream", `[${log.ts}] ${log.category}: ${log.message}`);
      });
    }
  }
};

function updateTelemetry(payload) {
  if (!payload) return;
  byId("telemetry-cpu").textContent = `${payload.cpu}%`;
  byId("telemetry-ram").textContent = `${payload.ram}%`;
  byId("telemetry-threat").textContent = `${payload.threat_score}%`;
  byId("telemetry-findings").textContent = payload.open_findings || 0;
  byId("telemetry-incidents").textContent = payload.open_incidents || 0;
}

async function fetchJSON(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function renderList(targetId, items) {
  const target = byId(targetId);
  if (!target) return;
  target.innerHTML = "";
  if (!items || items.length === 0) {
    target.innerHTML = `<div class="list-item">Aucune donnée disponible.</div>`;
    return;
  }
  items.forEach((item) => target.appendChild(item));
}

async function renderOverview() {
  const data = await fetchJSON("/api/overview");
  byId("kpi-risk").textContent = data.risk_score || 0;
  byId("kpi-assets").textContent = data.assets || 0;
  byId("kpi-findings").textContent = data.findings_open || 0;
  byId("kpi-incidents").textContent = data.incidents_open || 0;
  byId("kpi-roi").textContent = data.roi_estimate || 0;
}

async function renderAssets() {
  const data = await fetchJSON("/api/assets");
  const items = data.assets.slice(0, 8).map((asset) => {
    const el = document.createElement("div");
    el.className = "list-item";
    el.innerHTML = `
      <div class="title">${asset.name || asset.ip}</div>
      <div class="meta">${asset.ip} · ${asset.environment || "n/a"} · Criticité ${asset.criticality || 3}/5</div>
      <div class="meta">Dernier contact: ${asset.last_seen || "-"}</div>
    `;
    return el;
  });
  renderList("assets-list", items);
}

function severityBadge(sev) {
  return `<span class="severity ${sev}">${sev}</span>`;
}

async function renderFindings() {
  const data = await fetchJSON("/api/findings");
  const items = data.findings.slice(0, 8).map((finding) => {
    const sev = finding.severity || "medium";
    const el = document.createElement("div");
    el.className = "list-item";
    el.innerHTML = `
      <div class="title">${finding.title} ${severityBadge(sev)}</div>
      <div class="meta">Score: ${Math.round(finding.risk_score || 0)} · Source: ${finding.source || "scan"}</div>
      <div class="meta">Dernière observation: ${finding.last_seen || "-"}</div>
    `;
    return el;
  });
  renderList("findings-list", items);
}

async function renderIncidents() {
  const data = await fetchJSON("/api/incidents");
  const items = data.incidents.slice(0, 6).map((incident) => {
    const el = document.createElement("div");
    el.className = "list-item";
    el.innerHTML = `
      <div class="title">${incident.title} ${severityBadge(incident.severity || "medium")}</div>
      <div class="meta">Ouvert: ${incident.opened_at || "-"} · Statut: ${incident.status}</div>
      <div class="meta">${incident.description || ""}</div>
    `;
    return el;
  });
  renderList("incident-list", items);
}

async function renderActivity() {
  const data = await fetchJSON("/api/activity");
  if (!data.events) return;
  byId("audit-stream").innerHTML = "";
  data.events.forEach((evt) => {
    appendLog("audit-stream", `[${evt.ts}] ${evt.category}: ${evt.message}`);
  });
}

async function renderCharts() {
  const stats = await fetchJSON("/api/stats");
  const risk = await fetchJSON("/api/risk-breakdown");

  if (state.charts.threat) {
    state.charts.threat.destroy();
  }
  state.charts.threat = new Chart(byId("threatChart"), {
    type: "line",
    data: {
      labels: stats.labels,
      datasets: [
        {
          label: "Scans",
          data: stats.data,
          borderColor: "#57b8ff",
          backgroundColor: "rgba(87, 184, 255, 0.15)",
          fill: true,
          tension: 0.4,
        },
      ],
    },
    options: {
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
      },
      scales: {
        x: { ticks: { color: "#8aa0b3" }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { ticks: { color: "#8aa0b3" }, grid: { color: "rgba(255,255,255,0.05)" } },
      },
    },
  });

  const breakdown = risk.breakdown || {};
  if (state.charts.risk) {
    state.charts.risk.destroy();
  }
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
          backgroundColor: ["#ff5c7c", "#ffb454", "#57b8ff", "#00e5a8"],
        },
      ],
    },
    options: {
      maintainAspectRatio: false,
      plugins: {
        legend: { position: "bottom", labels: { color: "#8aa0b3" } },
      },
    },
  });
}

async function startScan() {
  const ip = byId("target-ip").value || "127.0.0.1";
  appendLog("scan-log", `[INIT] Scan target ${ip}`);
  try {
    const data = await fetchJSON(`/scan/${ip}`);
    appendLog("scan-log", `[OK] Ports ouverts: ${data.scan.open_ports.join(", ") || "Aucun"}`);
    if (data.results && data.results.length > 0) {
      data.results.forEach((res) => {
        appendLog("scan-log", `[${res.verdict}] Port ${res.port} (${res.score})`);
      });
    }
    await refreshAll();
  } catch (err) {
    appendLog("scan-log", `[ERROR] Scan failed`, "error");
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

window.onload = () => {
  refreshAll();
  setInterval(refreshAll, 30000);
};
