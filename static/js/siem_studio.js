function byId(id) {
  return document.getElementById(id);
}

function getHeaders(extra = {}) {
  const headers = new Headers(extra);
  const apiKey = localStorage.getItem("sentinel_api_key") || "";
  const tenant = localStorage.getItem("sentinel_tenant") || "";
  if (apiKey) headers.set("x-api-key", apiKey);
  if (tenant) headers.set("x-tenant-id", tenant);
  return headers;
}

async function fetchJSON(url, options = {}) {
  const headers = getHeaders(options.headers || {});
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

async function renderConnectors() {
  const data = await fetchJSON("/api/siem/connectors");
  const target = byId("connector-list");
  target.innerHTML = "";
  (data.connectors || []).forEach((c) => {
    target.appendChild(
      row(
        `#${c.id} ${c.name}`,
        `provider=${c.provider} · enabled=${c.enabled ? "yes" : "no"}`,
        JSON.stringify(c.field_mapping || {})
      )
    );
  });
}

async function renderRules() {
  const data = await fetchJSON("/api/detection-rules");
  const target = byId("rules-list");
  target.innerHTML = "";
  (data.rules || []).forEach((r) => {
    target.appendChild(
      row(
        `#${r.id} ${r.name}`,
        `severity=${r.severity} · source=${r.source_type}`,
        r.query || ""
      )
    );
  });
}

async function saveConnector() {
  try {
    const payload = {
      id: byId("connector-id").value ? Number(byId("connector-id").value) : undefined,
      name: byId("connector-name").value || "Connector",
      provider: byId("connector-provider").value || "generic",
      field_mapping: JSON.parse(byId("connector-mapping").value || "{}"),
      enabled: true,
    };
    const data = await fetchJSON("/api/siem/connectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (data.connector_id) {
      byId("test-connector-id").value = data.connector_id;
      byId("sim-connector-id").value = data.connector_id;
    }
    await renderConnectors();
  } catch (e) {
    byId("single-output").textContent = `Connector save failed: ${e.message}`;
  }
}

async function saveRule() {
  try {
    await fetchJSON("/api/detection-rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: byId("rule-name").value || "Rule",
        severity: byId("rule-severity").value || "medium",
        source_type: byId("rule-source").value || "siem",
        query: byId("rule-query").value || "",
        enabled: true,
      }),
    });
    await renderRules();
  } catch (e) {
    byId("single-output").textContent = `Rule save failed: ${e.message}`;
  }
}

async function runSingleTest() {
  try {
    const payload = {
      connector_id: byId("test-connector-id").value ? Number(byId("test-connector-id").value) : undefined,
      sample_event: JSON.parse(byId("test-event").value || "{}"),
    };
    const data = await fetchJSON("/api/siem/rules/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    byId("single-output").textContent = JSON.stringify(data, null, 2);
  } catch (e) {
    byId("single-output").textContent = `Single test failed: ${e.message}`;
  }
}

async function runBatchSimulation() {
  try {
    const payload = {
      connector_id: byId("sim-connector-id").value ? Number(byId("sim-connector-id").value) : undefined,
      events: JSON.parse(byId("sim-events").value || "[]"),
    };
    const data = await fetchJSON("/api/siem/rules/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    byId("batch-output").textContent = JSON.stringify(data, null, 2);
  } catch (e) {
    byId("batch-output").textContent = `Batch simulation failed: ${e.message}`;
  }
}

window.addEventListener("load", async () => {
  byId("ctx-api-key").value = localStorage.getItem("sentinel_api_key") || "";
  byId("ctx-tenant").value = localStorage.getItem("sentinel_tenant") || "";
  byId("btn-ctx-save").addEventListener("click", () => {
    localStorage.setItem("sentinel_api_key", byId("ctx-api-key").value || "");
    localStorage.setItem("sentinel_tenant", byId("ctx-tenant").value || "");
  });
  byId("btn-save-connector").addEventListener("click", saveConnector);
  byId("btn-save-rule").addEventListener("click", saveRule);
  byId("btn-test-single").addEventListener("click", runSingleTest);
  byId("btn-test-batch").addEventListener("click", runBatchSimulation);

  byId("connector-mapping").value = JSON.stringify(
    {
      src_ip: "source.ip",
      dst_ip: "destination.ip",
      username: "user.name",
      event_type: "event.type",
      message: "message",
      host: "host.name",
    },
    null,
    2
  );

  await Promise.all([renderConnectors(), renderRules()]);
});
