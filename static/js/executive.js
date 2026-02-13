async function fetchJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function byId(id) {
  return document.getElementById(id);
}

function severityBadge(sev) {
  return `<span class="severity ${sev}">${sev}</span>`;
}

async function renderExecutive() {
  const overview = await fetchJSON("/api/overview");
  byId("exec-risk").textContent = overview.risk_score || 0;
  byId("exec-assets").textContent = overview.assets || 0;
  byId("exec-findings").textContent = overview.findings_open || 0;
  byId("exec-roi").textContent = overview.roi_estimate || 0;
  if (byId("exec-sla")) byId("exec-sla").textContent = overview.sla_breach_open || 0;
  if (byId("exec-mttr")) byId("exec-mttr").textContent = `${overview.mttr_hours || 0}h`;

  const risk = await fetchJSON("/api/risk-breakdown");
  const breakdown = risk.breakdown || {};
  new Chart(byId("exec-risk-chart"), {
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

  const findings = await fetchJSON("/api/findings");
  const target = byId("exec-top-findings");
  target.innerHTML = "";
  findings.findings.slice(0, 5).forEach((finding) => {
    const sev = finding.severity || "medium";
    const item = document.createElement("div");
    item.className = "list-item";
    item.innerHTML = `
      <div class="title">${finding.title} ${severityBadge(sev)}</div>
      <div class="meta">Score: ${Math.round(finding.risk_score || 0)} · Source: ${finding.source || "scan"}</div>
    `;
    target.appendChild(item);
  });
}

window.onload = () => {
  renderExecutive();
};
