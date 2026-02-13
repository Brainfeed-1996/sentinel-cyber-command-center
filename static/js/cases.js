function byId(id) {
  return document.getElementById(id);
}

async function fetchJSON(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const apiKey = localStorage.getItem("sentinel_api_key") || "";
  const tenant = localStorage.getItem("sentinel_tenant") || "";
  if (apiKey) headers.set("x-api-key", apiKey);
  if (tenant) headers.set("x-tenant-id", tenant);
  const res = await fetch(url, { ...options, headers });
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(txt || `HTTP ${res.status}`);
  }
  return res.json();
}

function row(title, meta, extra = "") {
  const el = document.createElement("div");
  el.className = "list-item";
  el.innerHTML = `<div class="title">${title}</div><div class="meta">${meta}</div><div class="meta">${extra}</div>`;
  return el;
}

function sevBadge(sev) {
  return `<span class="severity ${sev}">${sev}</span>`;
}

async function renderSummary() {
  const data = await fetchJSON("/api/cases/summary");
  byId("case-backlog").textContent = data.backlog || 0;
  byId("case-assigned").textContent = data.assigned || 0;
  byId("case-critical").textContent = data.unresolved_critical || 0;
  byId("case-sla").textContent = data.sla_breach_open || 0;
}

async function renderFindings() {
  const data = await fetchJSON("/api/findings?status=all");
  const target = byId("cases-findings");
  target.innerHTML = "";
  (data.findings || []).slice(0, 30).forEach((f) => {
    const badge = sevBadge(f.severity || "medium");
    const sla = f.sla_breached ? "SLA breached" : `Due ${f.due_at || "-"}`;
    target.appendChild(
      row(
        `#${f.id} ${f.title} ${badge}`,
        `${f.asset_ip || "asset"} · status=${f.status} · owner=${f.assignee || "unassigned"}`,
        `${sla} · MITRE ${f.mitre_technique || "-"}`
      )
    );
  });
}

async function renderPlaybooks() {
  const data = await fetchJSON("/api/playbooks");
  const target = byId("case-playbooks");
  target.innerHTML = "";
  (data.playbooks || []).forEach((pb) => {
    target.appendChild(
      row(
        pb.name,
        `trigger: ${pb.trigger_condition || "-"}`,
        `owner: ${pb.owner || "-"}`
      )
    );
  });
}

async function loadNotes() {
  const id = Number(byId("n-id").value || byId("f-id").value || 0);
  if (!id) return;
  const data = await fetchJSON(`/api/findings/${id}/notes`);
  const target = byId("case-notes");
  target.innerHTML = "";
  (data.notes || []).forEach((n) => {
    const line = document.createElement("div");
    line.className = "log";
    line.textContent = `[${n.created_at}] ${n.author}: ${n.note}`;
    target.appendChild(line);
  });
}

async function loadIncidentTimeline() {
  const incidentId = Number(byId("i-id").value || 0);
  if (!incidentId) return;
  const data = await fetchJSON(`/api/incidents/${incidentId}/timeline`);
  const target = byId("incident-timeline");
  target.innerHTML = "";
  (data.timeline || []).forEach((item) => {
    const line = document.createElement("div");
    line.className = "log";
    line.textContent = `[${item.created_at}] ${item.event_type} · ${item.author}: ${item.details}`;
    target.appendChild(line);
  });
}

async function addIncidentTimelineEvent() {
  const incidentId = Number(byId("i-id").value || 0);
  if (!incidentId) return;
  try {
    await fetchJSON(`/api/incidents/${incidentId}/timeline`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        event_type: byId("i-type").value,
        author: byId("i-author").value || "analyst",
        details: byId("i-details").value || "",
      }),
    });
    byId("i-details").value = "";
    await loadIncidentTimeline();
  } catch (e) {
    byId("incident-timeline").textContent = `Timeline failed: ${e.message}`;
  }
}

async function renderSlaPolicy() {
  const data = await fetchJSON("/api/sla-policy");
  const policy = data.policy || {};
  byId("sla-critical").value = policy.critical || 24;
  byId("sla-high").value = policy.high || 72;
  byId("sla-medium").value = policy.medium || 168;
  byId("sla-low").value = policy.low || 336;
}

async function saveSlaPolicy() {
  try {
    await fetchJSON("/api/sla-policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        policy: {
          critical: Number(byId("sla-critical").value || 24),
          high: Number(byId("sla-high").value || 72),
          medium: Number(byId("sla-medium").value || 168),
          low: Number(byId("sla-low").value || 336),
        },
      }),
    });
    await refreshAll();
  } catch (e) {
    byId("siem-test-output").textContent = `SLA update failed: ${e.message}`;
  }
}

async function saveSiemConnector() {
  try {
    const mapping = JSON.parse(byId("siem-mapping").value || "{}");
    const data = await fetchJSON("/api/siem/connectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: byId("siem-name").value || "Connector",
        provider: byId("siem-provider").value || "generic",
        field_mapping: mapping,
        enabled: true,
      }),
    });
    byId("siem-connector-id").value = data.connector_id || "";
  } catch (e) {
    byId("siem-test-output").textContent = `Connector save failed: ${e.message}`;
  }
}

async function testSiemRules() {
  try {
    const sampleEvent = JSON.parse(byId("siem-event").value || "{}");
    const connectorId = Number(byId("siem-connector-id").value || 0);
    const data = await fetchJSON("/api/siem/rules/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        connector_id: connectorId || undefined,
        sample_event: sampleEvent,
      }),
    });
    byId("siem-test-output").textContent = JSON.stringify(data, null, 2);
  } catch (e) {
    byId("siem-test-output").textContent = `Rule test failed: ${e.message}`;
  }
}

async function updateFinding() {
  const findingId = Number(byId("f-id").value || 0);
  if (!findingId) return;
  try {
    await fetchJSON(`/api/findings/${findingId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        assignee: byId("f-assignee").value || "",
        status: byId("f-status").value,
        severity: byId("f-severity").value,
      }),
    });
    await refreshAll();
  } catch (e) {
    byId("case-notes").textContent = `Update failed: ${e.message}`;
  }
}

async function promoteIncident() {
  const findingId = Number(byId("f-id").value || 0);
  if (!findingId) return;
  try {
    const data = await fetchJSON(`/api/findings/${findingId}/promote-incident`, { method: "POST" });
    if (data.incident_id) {
      byId("i-id").value = data.incident_id;
      await loadIncidentTimeline();
    }
    await refreshAll();
  } catch (e) {
    byId("case-notes").textContent = `Promote failed: ${e.message}`;
  }
}

async function addNote() {
  const findingId = Number(byId("n-id").value || 0);
  if (!findingId) return;
  try {
    await fetchJSON(`/api/findings/${findingId}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        author: byId("n-author").value || "analyst",
        note: byId("n-note").value || "",
      }),
    });
    byId("n-note").value = "";
    await loadNotes();
  } catch (e) {
    byId("case-notes").textContent = `Note failed: ${e.message}`;
  }
}

async function refreshAll() {
  await Promise.all([renderSummary(), renderFindings(), renderPlaybooks(), renderSlaPolicy()]);
}

window.addEventListener("load", async () => {
  byId("ctx-api-key").value = localStorage.getItem("sentinel_api_key") || "";
  byId("ctx-tenant").value = localStorage.getItem("sentinel_tenant") || "";
  byId("btn-ctx-save").addEventListener("click", () => {
    localStorage.setItem("sentinel_api_key", byId("ctx-api-key").value || "");
    localStorage.setItem("sentinel_tenant", byId("ctx-tenant").value || "");
  });
  byId("btn-update").addEventListener("click", updateFinding);
  byId("btn-incident").addEventListener("click", promoteIncident);
  byId("btn-note").addEventListener("click", addNote);
  byId("btn-incident-event").addEventListener("click", addIncidentTimelineEvent);
  byId("btn-sla-save").addEventListener("click", saveSlaPolicy);
  byId("btn-siem-save").addEventListener("click", saveSiemConnector);
  byId("btn-siem-test").addEventListener("click", testSiemRules);
  byId("n-id").addEventListener("change", loadNotes);
  byId("i-id").addEventListener("change", loadIncidentTimeline);
  byId("siem-mapping").value = JSON.stringify({
    src_ip: "source.ip",
    dst_ip: "destination.ip",
    username: "user.name",
    event_type: "event.type",
    message: "message",
    host: "host.name",
  }, null, 2);
  await refreshAll();
});
