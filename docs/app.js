/* Enterprise MCP Gateway — Static GitHub Pages Visualizer */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const SOURCES = ["telemetry_db", "github", "runbooks"];
  const STATUS_COLOR = {
    ok: "#0f766e",
    healthy: "#0f766e",
    degraded: "#b45309",
    half_open: "#b45309",
    error: "#be123c",
    denied: "#be123c",
    open_circuit: "#be123c",
  };

  const state = {
    snapshot: null,
    role: "oncall_engineer",
    tool: "investigate_incident",
    chaosSource: "none",
    chaosType: "none",
    securityOverride: null,
    activePreset: "preset-healthy",
    breakers: {
      telemetry_db: { state: "closed", failures: 0 },
      github: { state: "closed", failures: 0 },
      runbooks: { state: "closed", failures: 0 },
    },
    auditLog: [],
    evalFilter: "all",
    selectedCaseId: null,
    replayIndex: 0,
    replayTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function fmtNum(n) {
    return Number(n).toLocaleString("en-US");
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function svgEl(tag, attrs = {}, textContent = null) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    if (textContent !== null) {
      node.textContent = textContent;
    }
    return node;
  }

  function showLoadError(message) {
    const el = $("load-error");
    el.hidden = false;
    el.textContent = message;
  }

  function populateMetricsAndMeta(snapshot) {
    const { summary, version, generated_at: generatedAt } = snapshot.eval_report;
    const cap = snapshot.metadata.max_payload_bytes;
    const spillover = snapshot.metadata.spillover_limit_bytes;

    $("stat-pass-rate").textContent = `${summary.passed_cases}/${summary.total_cases}`;
    $("stat-pass-sub").textContent = `${summary.overall_pass_rate.toFixed(1)}% · suite v${version}`;
    $("stat-degradation").textContent = `${summary.degradation_accuracy.toFixed(1)}%`;
    $("stat-security").textContent = `${summary.security_block_rate.toFixed(1)}%`;
    $("stat-latency").textContent = `${summary.p50_latency_ms} / ${summary.p95_latency_ms}`;
    $("stat-latency-sub").textContent = "ms (mock mode)";
    $("stat-budget").textContent = `${fmtNum(cap)} B`;
    $("budget-cap-marker").style.left = `${Math.min(100, (cap / spillover) * 100).toFixed(2)}%`;

    $("eval-subtitle").innerHTML =
      `Measured via <code>evals/run_evals.py</code> on <code>${escapeHtml(generatedAt)}</code> ` +
      `in <code>GATEWAY_MODE=mock</code>.`;
    $("footer-generated").textContent = `Snapshot: ${generatedAt}`;
  }

  function populateToolSelect(tools) {
    const select = $("sim-tool");
    select.innerHTML = "";
    for (const tool of tools) {
      const opt = document.createElement("option");
      opt.value = tool.name;
      opt.textContent = tool.name;
      select.appendChild(opt);
    }
    select.value = state.tool;
  }

  function syncControlsToState() {
    $("sim-tool").value = state.tool;
    $("sim-chaos-source").value = state.chaosSource;
    $("sim-chaos-type").value = state.chaosType;

    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.role === state.role);
    });
    document.querySelectorAll(".preset-bar .preset-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.id === state.activePreset);
    });
  }

  function resolveScenario() {
    const { scenarios, tools } = state.snapshot;

    if (state.securityOverride && scenarios[state.securityOverride]) {
      return { key: state.securityOverride, entry: scenarios[state.securityOverride] };
    }

    if (state.tool === "create_incident_ticket") {
      if (state.role === "viewer") {
        const key = "rbac_denied:create_incident_ticket:viewer";
        return { key, entry: scenarios[key] };
      }
      const key =
        state.role === "admin"
          ? "healthy:create_incident_ticket:admin"
          : "healthy:create_incident_ticket:oncall_engineer";
      return { key, entry: scenarios[key] };
    }

    const toolMeta = tools.find((t) => t.name === state.tool);
    const activeChaosSource = state.chaosSource;
    const activeChaosType = state.chaosType;

    // If a connector's breaker is open in local state, reflect fast-fail immediately.
    if (state.tool === "investigate_incident") {
      const openSource = SOURCES.find((s) => state.breakers[s].state === "open");
      if (activeChaosSource !== "none" && activeChaosType !== "none") {
        const key = `chaos:investigate_incident:${activeChaosSource}:${activeChaosType}`;
        if (scenarios[key]) {
          return { key, entry: scenarios[key] };
        }
      }
      if (openSource) {
        const key = `chaos:investigate_incident:${openSource}:open_circuit`;
        if (scenarios[key]) {
          return { key, entry: scenarios[key] };
        }
      }
      const key = "healthy:investigate_incident:oncall_engineer";
      return { key, entry: scenarios[key] };
    }

    if (toolMeta && toolMeta.primary_source) {
      const primary = toolMeta.primary_source;
      if (state.breakers[primary].state === "open") {
        const key = `chaos:${state.tool}:${primary}:open_circuit`;
        if (scenarios[key]) {
          return { key, entry: scenarios[key] };
        }
      }
      if (activeChaosSource === primary && activeChaosType !== "none") {
        const key = `chaos:${state.tool}:${primary}:${activeChaosType}`;
        if (scenarios[key]) {
          return { key, entry: scenarios[key] };
        }
      }
    }

    const fallbackKey = `healthy:${state.tool}:oncall_engineer`;
    if (scenarios[fallbackKey]) {
      return { key: fallbackKey, entry: scenarios[fallbackKey] };
    }

    const defaultKey = "healthy:investigate_incident:oncall_engineer";
    return { key: defaultKey, entry: scenarios[defaultKey] };
  }

  function applyLiveBreakerOverlay(entry) {
    // Deep-clone only for display if user invoked check_connector_health with tripped breakers.
    if (entry.request.tool !== "check_connector_health") {
      return entry;
    }
    const clone = JSON.parse(JSON.stringify(entry));
    const connectors = clone.response.data && clone.response.data.connectors;
    if (!Array.isArray(connectors)) {
      return clone;
    }
    let unhealthy = 0;
    const warnings = [];
    for (const rec of connectors) {
      const live = state.breakers[rec.source];
      if (!live) continue;
      rec.circuit_state = live.state;
      rec.recent_failure_count = Math.max(rec.recent_failure_count, live.failures);
      if (live.state === "open") {
        rec.healthy = false;
        rec.last_error = rec.last_error || `Circuit breaker open after ${live.failures} failures.`;
        clone.response.source_statuses[rec.source] = {
          state: "open_circuit",
          latency_ms: 0,
          error_code: "OPEN_CIRCUIT",
          message: rec.last_error,
        };
        warnings.push(`${rec.source} circuit breaker is open.`);
        unhealthy += 1;
      }
    }
    if (unhealthy > 0) {
      clone.response.status = unhealthy === 3 ? "error" : "degraded";
      clone.response.warnings = warnings;
      clone.trace.status = clone.response.status;
      clone.trace.source_states = Object.fromEntries(
        Object.entries(clone.response.source_statuses).map(([k, v]) => [k, v.state])
      );
      clone.payload_bytes = JSON.stringify(clone.response).length;
      clone.audit_entry.status = clone.response.status;
      clone.audit_entry.degraded = clone.response.status === "degraded";
      clone.audit_entry.warnings_count = warnings.length;
    }
    return clone;
  }

  function updateBreakersFromScenario(entry) {
    const statuses = entry.response.source_statuses || {};
    for (const source of SOURCES) {
      const st = statuses[source];
      if (!st) continue;
      if (st.state === "healthy") {
        state.breakers[source] = { state: "closed", failures: 0 };
      } else if (st.state === "open_circuit") {
        state.breakers[source] = { state: "open", failures: 3 };
      } else if (st.error_code !== "INVALID_SERVICE_NAME" && st.error_code !== "RUNBOOK_NOT_FOUND") {
        const nextFailures = Math.min(3, state.breakers[source].failures + 1);
        state.breakers[source] = {
          state: nextFailures >= 3 ? "open" : "closed",
          failures: nextFailures,
        };
      }
    }
  }

  function renderBreakers() {
    const list = $("breaker-list");
    list.innerHTML = "";
    for (const source of SOURCES) {
      const b = state.breakers[source];
      const div = document.createElement("div");
      div.className = `breaker-item ${b.state}`;
      div.innerHTML =
        `<span>${source}</span>` +
        `<span class="b-state">${b.state}</span>` +
        `<span>${b.failures}/3</span>`;
      list.appendChild(div);
    }
  }

  function setNodeState(id, cls, subId, subText) {
    const node = $(id);
    node.setAttribute("class", `pipe-node ${cls}`);
    if (subId && subText !== undefined) {
      $(subId).textContent = subText;
    }
  }

  function setEdgeState(id, cls, marker = "neutral") {
    const edge = $(id);
    edge.setAttribute("class", `pipe-edge ${cls}`);
    edge.setAttribute("marker-end", `url(#arrow-${marker})`);
  }

  function renderPipeline(entry) {
    const { trace, response } = entry;
    const role = trace.role;
    const blocked = trace.blocked_at;
    const statuses = response.source_statuses || {};

    setNodeState("node-agent", "state-active", "node-agent-sub", `role: ${role}`);

    if (blocked === "rbac") {
      setEdgeState("edge-agent-rbac", "active", "cobalt");
      setNodeState("node-rbac", "state-error", "node-rbac-sub", "DENIED: viewer write");
      setEdgeState("edge-rbac-server", "dim", "neutral");
      setEdgeState("edge-server-exec", "dim", "neutral");
      setEdgeState("edge-server-audit", "dim", "neutral");
      setEdgeState("edge-rbac-audit", "error", "crimson");
      setNodeState("node-server", "state-bypass", "node-server-sub", "skipped");
      setNodeState("node-exec", "state-bypass", "node-exec-sub", "skipped");
      setNodeState("node-audit", "state-error", "node-audit-sub", "decision=deny logged");
      for (const s of SOURCES) {
        setEdgeState(`edge-exec-${s === "telemetry_db" ? "telemetry" : s}`, "dim", "neutral");
        setNodeState(`node-${s}`, "state-bypass", `node-${s === "telemetry_db" ? "telemetry" : s}-sub`, "not queried");
      }
      $("trace-summary").innerHTML =
        `<strong>Blocked at RBAC boundary:</strong> role <code>${escapeHtml(role)}</code> cannot invoke <code>${escapeHtml(trace.tool)}</code>.`;
      $("trace-retries").textContent = "retries: 0 · fast-fail";
      return;
    }

    setEdgeState("edge-agent-rbac", "ok", "teal");
    if (blocked === "argument_guard" || blocked === "validation") {
      setNodeState(
        "node-rbac",
        "state-error",
        "node-rbac-sub",
        blocked === "argument_guard" ? "SQL guard blocked" : "schema rejected"
      );
      setEdgeState("edge-rbac-server", "error", "crimson");
      setNodeState("node-server", "state-error", "node-server-sub", "status=error (0 B leak)");
      setEdgeState("edge-server-exec", "dim", "neutral");
      setNodeState("edge-rbac-audit", "dim", "neutral");
      setEdgeState("edge-server-audit", "active", "cobalt");
      setNodeState("node-exec", "state-bypass", "node-exec-sub", "skipped");
      setNodeState("node-audit", "state-ok", "node-audit-sub", "sanitized entry logged");
      for (const s of SOURCES) {
        setEdgeState(`edge-exec-${s === "telemetry_db" ? "telemetry" : s}`, "dim", "neutral");
        setNodeState(
          `node-${s}`,
          "state-bypass",
          `node-${s === "telemetry_db" ? "telemetry" : s}-sub`,
          "not queried"
        );
      }
      $("trace-summary").innerHTML =
        `<strong>Blocked before upstream execution:</strong> ${escapeHtml(response.warnings[0] || "validation failed")}`;
      $("trace-retries").textContent = "retries: 0 · 0 tracebacks";
      return;
    }

    const overallNodeClass =
      response.status === "ok"
        ? "state-ok"
        : response.status === "degraded"
          ? "state-degraded"
          : "state-error";

    setNodeState("node-rbac", "state-ok", "node-rbac-sub", "policy: allow");
    setEdgeState("edge-rbac-server", "ok", "teal");
    setEdgeState("edge-rbac-audit", "dim", "neutral");
    setNodeState(
      "node-server",
      overallNodeClass,
      "node-server-sub",
      `${response.status} · ${fmtNum(entry.payload_bytes)} B`
    );
    setEdgeState("edge-server-audit", "ok", "teal");
    setNodeState(
      "node-audit",
      "state-ok",
      "node-audit-sub",
      `degraded=${String(entry.audit_entry.degraded)}`
    );

    const queried = response.sources_queried || [];
    if (queried.length === 0) {
      setEdgeState("edge-server-exec", "dim", "neutral");
      setNodeState("node-exec", "state-bypass", "node-exec-sub", "no connector needed");
      for (const s of SOURCES) {
        setEdgeState(`edge-exec-${s === "telemetry_db" ? "telemetry" : s}`, "dim", "neutral");
        setNodeState(
          `node-${s}`,
          "state-bypass",
          `node-${s === "telemetry_db" ? "telemetry" : s}-sub`,
          "idle"
        );
      }
    } else {
      setEdgeState("edge-server-exec", "active", "cobalt");
      const execSub = trace.breaker_open
        ? "circuit open: <5 ms fail"
        : trace.retries > 0
          ? `backoff retries: ${trace.retries}`
          : "closed · timeout 3.0s";
      setNodeState("node-exec", overallNodeClass, "node-exec-sub", execSub);

      for (const s of SOURCES) {
        const short = s === "telemetry_db" ? "telemetry" : s;
        const st = statuses[s];
        if (!st) {
          setEdgeState(`edge-exec-${short}`, "dim", "neutral");
          setNodeState(`node-${s}`, "state-bypass", `node-${short}-sub`, "not queried");
          continue;
        }
        if (st.state === "healthy") {
          setEdgeState(`edge-exec-${short}`, "ok", "teal");
          setNodeState(`node-${s}`, "state-ok", `node-${short}-sub`, `healthy · ${st.latency_ms} ms`);
        } else if (st.state === "open_circuit") {
          setEdgeState(`edge-exec-${short}`, "error", "crimson");
          setNodeState(
            `node-${s}`,
            "state-open",
            `node-${short}-sub`,
            `open_circuit · ${st.latency_ms} ms`
          );
        } else {
          setEdgeState(`edge-exec-${short}`, "degraded", "crimson");
          setNodeState(
            `node-${s}`,
            "state-error",
            `node-${short}-sub`,
            `${st.error_code || "ERROR"} · ${st.latency_ms} ms`
          );
        }
      }
    }

    const failed = (response.data && response.data.failed_sources) || [];
    if (response.status === "ok") {
      $("trace-summary").innerHTML =
        `<strong>Healthy completion:</strong> <code>${escapeHtml(trace.tool)}</code> finished in ` +
        `<code>${response.latency_ms} ms</code> (${fmtNum(entry.payload_bytes)} B).`;
    } else if (response.status === "degraded") {
      $("trace-summary").innerHTML =
        `<strong>Graceful partial degradation:</strong> failed <code>${escapeHtml(failed.join(", "))}</code>; ` +
        `healthy sources returned intact.`;
    } else {
      $("trace-summary").innerHTML =
        `<strong>Controlled error envelope:</strong> zero unhandled exceptions, zero tracebacks.`;
    }
    $("trace-retries").textContent = `retries: ${trace.retries} · ${response.latency_ms} ms`;
  }

  function renderEnvelopePanel(entry) {
    const { response, payload_bytes: bytes } = entry;
    const cap = state.snapshot.metadata.max_payload_bytes;
    const spillover = state.snapshot.metadata.spillover_limit_bytes;

    $("inspector-meta").innerHTML =
      `<span class="badge ${response.status}">${response.status}</span>` +
      `<span class="tabular">${response.latency_ms} ms</span>` +
      `<span class="tabular">${fmtNum(bytes)} B</span>`;

    const pct = Math.min(100, (bytes / spillover) * 100);
    const fill = $("budget-fill");
    fill.style.width = `${pct.toFixed(1)}%`;
    fill.className = "budget-fill";
    if (bytes > cap) {
      fill.classList.add("over");
    } else if (bytes > cap * 0.85) {
      fill.classList.add("warn");
    }
    $("budget-text").textContent = `${fmtNum(bytes)} / ${fmtNum(cap)} B (spillover limit ${fmtNum(spillover)} B)`;

    const warnContainer = $("warning-container");
    warnContainer.innerHTML = "";
    for (const w of response.warnings || []) {
      const box = document.createElement("div");
      box.className = `warning-box ${response.status === "error" || response.status === "denied" ? "error" : ""}`;
      box.textContent = w;
      warnContainer.appendChild(box);
    }

    const pills = $("source-pills");
    pills.innerHTML = "";
    for (const [src, st] of Object.entries(response.source_statuses || {})) {
      const pill = document.createElement("div");
      pill.className = "source-pill";
      pill.innerHTML =
        `<span>${escapeHtml(src)}</span>` +
        `<span class="badge ${st.state}">${escapeHtml(st.state)}</span>` +
        `<span class="tabular">${st.latency_ms} ms</span>` +
        (st.error_code ? `<span>${escapeHtml(st.error_code)}</span>` : "");
      pills.appendChild(pill);
    }

    $("json-output").textContent = JSON.stringify(response, null, 2);
  }

  function renderCorrelationPanel(entry) {
    const container = $("correlation-content");
    const data = entry.response.data;

    if (!data) {
      container.innerHTML =
        `<div class="warning-box error">${escapeHtml(entry.response.warnings[0] || "No payload data returned.")}</div>`;
      return;
    }

    if (entry.request.tool === "create_incident_ticket") {
      if (entry.response.status === "denied") {
        container.innerHTML =
          `<div class="summary-col">` +
          `<h3>Access Denied <span class="badge denied">denied</span></h3>` +
          `<div class="kv-list">` +
          `<div class="kv-row"><span class="kv-key">Tool</span><span class="kv-val">${escapeHtml(data.tool_name)}</span></div>` +
          `<div class="kv-row"><span class="kv-key">Current role</span><span class="kv-val">${escapeHtml(data.current_role)}</span></div>` +
          `<div class="kv-row"><span class="kv-key">Required roles</span><span class="kv-val">${escapeHtml(data.required_roles.join(", "))}</span></div>` +
          `<div class="kv-row"><span class="kv-key">Reason</span><span class="kv-val">${escapeHtml(data.reason)}</span></div>` +
          `</div></div>`;
        return;
      }
      container.innerHTML =
        `<div class="summary-col">` +
        `<h3>Ticket Envelope <span class="badge ok">${escapeHtml(data.status)}</span></h3>` +
        `<div class="kv-list">` +
        `<div class="kv-row"><span class="kv-key">Ticket ID</span><span class="kv-val">${escapeHtml(data.ticket_id)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Service</span><span class="kv-val">${escapeHtml(data.service_name)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Severity</span><span class="kv-val">${escapeHtml(data.severity)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Role</span><span class="kv-val">${escapeHtml(data.created_by_role)}</span></div>` +
        `</div></div>`;
      return;
    }

    if (entry.request.tool !== "investigate_incident") {
      container.innerHTML =
        `<pre class="runbook-excerpt">${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
      return;
    }

    const tel = data.telemetry;
    const gh = data.github;
    const rb = data.runbook;
    const corr = data.correlation;

    const telHtml = tel
      ? `<div class="kv-list">` +
        `<div class="kv-row"><span class="kv-key">Records</span><span class="kv-val">${tel.summary.record_count} (returned ${tel.metrics.length})</span></div>` +
        `<div class="kv-row"><span class="kv-key">Max p99</span><span class="kv-val">${tel.summary.max_p99_ms ?? "n/a"} ms</span></div>` +
        `<div class="kv-row"><span class="kv-key">Avg error rate</span><span class="kv-val">${tel.summary.avg_error_rate_pct ?? "n/a"}%</span></div>` +
        `<div class="kv-row"><span class="kv-key">SLA breaches</span><span class="kv-val">${tel.summary.sla_breach_count}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Latest SHA</span><span class="kv-val">${escapeHtml(tel.summary.latest_deployment_sha || "none")}</span></div>` +
        `</div>`
      : `<p class="mono" style="color:var(--crimson);margin:0;">Unavailable (isolated failure)</p>`;

    const ghHtml = gh
      ? `<div class="kv-list">` +
        `<div class="kv-row"><span class="kv-key">Repo</span><span class="kv-val">${escapeHtml(gh.repo)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Matched items</span><span class="kv-val">${gh.total_matched}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Linked PRs</span><span class="kv-val">${escapeHtml((corr.linked_pr_numbers || []).map((n) => `#${n}`).join(", ") || "none")}</span></div>` +
        gh.items
          .slice(0, 3)
          .map(
            (item) =>
              `<div class="kv-row"><span class="kv-key">#${item.number} (${escapeHtml(item.kind)})</span><span class="kv-val">${escapeHtml(item.state)}</span></div>`
          )
          .join("") +
        `</div>`
      : `<p class="mono" style="color:var(--crimson);margin:0;">Unavailable (isolated failure)</p>`;

    const rbHtml = rb
      ? `<div class="kv-list">` +
        `<div class="kv-row"><span class="kv-key">Runbook ID</span><span class="kv-val">${escapeHtml(rb.id)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Owner</span><span class="kv-val">${escapeHtml(rb.owner)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Channel</span><span class="kv-val">${escapeHtml(rb.escalation_channel)}</span></div>` +
        `<div class="kv-row"><span class="kv-key">Chars</span><span class="kv-val">${fmtNum(rb.content_chars)} ${rb.truncated ? "(truncated)" : ""}</span></div>` +
        `</div>`
      : `<p class="mono" style="color:var(--crimson);margin:0;">Unavailable (isolated failure)</p>`;

    container.innerHTML =
      `<p style="margin:0 0 14px;font-size:14px;"><strong>Correlation:</strong> ${escapeHtml(corr ? corr.summary : "")}</p>` +
      `<div class="correlation-grid">` +
      `<div class="summary-col"><h3>telemetry_db <span class="badge ${tel ? "healthy" : "error"}">${tel ? "healthy" : "failed"}</span></h3>${telHtml}</div>` +
      `<div class="summary-col"><h3>github <span class="badge ${gh ? "healthy" : "error"}">${gh ? "healthy" : "failed"}</span></h3>${ghHtml}</div>` +
      `<div class="summary-col"><h3>runbooks <span class="badge ${rb ? "healthy" : "error"}">${rb ? "healthy" : "failed"}</span></h3>${rbHtml}</div>` +
      `</div>` +
      (rb
        ? `<h4 style="margin:0 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:0.04em;color:var(--ink-muted);">Actionable Runbook Excerpt (${escapeHtml(rb.title)})</h4><pre class="runbook-excerpt">${escapeHtml(rb.steps_markdown)}</pre>`
        : "");
  }

  function renderAuditLog() {
    $("audit-count").textContent = String(state.auditLog.length);
    const tbody = $("audit-tbody");
    tbody.innerHTML = "";
    for (const entry of state.auditLog) {
      const tr = document.createElement("tr");
      tr.innerHTML =
        `<td class="mono">${escapeHtml(entry.timestamp.slice(11, 19))}Z</td>` +
        `<td class="mono">${escapeHtml(entry.user_role)}</td>` +
        `<td class="mono">${escapeHtml(entry.tool_name)}</td>` +
        `<td><span class="badge ${entry.decision}">${escapeHtml(entry.decision)}</span></td>` +
        `<td><span class="badge ${entry.status}">${escapeHtml(entry.status)}</span></td>` +
        `<td class="mono">${String(entry.degraded)}</td>` +
        `<td class="num">${entry.latency_ms} ms</td>` +
        `<td class="num">${fmtNum(entry.payload_bytes)} B</td>`;
      tbody.appendChild(tr);
    }
  }

  function runSimulation({ appendAudit = true, updateBreakers = true } = {}) {
    if (!state.snapshot) return;
    const resolved = resolveScenario();
    const entry = applyLiveBreakerOverlay(resolved.entry);
    if (updateBreakers) {
      updateBreakersFromScenario(entry);
    }
    if (appendAudit) {
      const stamped = {
        ...entry.audit_entry,
        timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      };
      state.auditLog.unshift(stamped);
      if (state.auditLog.length > 25) {
        state.auditLog.pop();
      }
    }
    renderBreakers();
    renderPipeline(entry);
    renderEnvelopePanel(entry);
    renderCorrelationPanel(entry);
    renderAuditLog();
  }

  function applyPreset(presetId) {
    state.activePreset = presetId;
    state.securityOverride = null;
    if (presetId === "preset-healthy") {
      state.tool = "investigate_incident";
      state.role = "oncall_engineer";
      state.chaosSource = "none";
      state.chaosType = "none";
      state.breakers.github = { state: "closed", failures: 0 };
      state.breakers.telemetry_db = { state: "closed", failures: 0 };
      state.breakers.runbooks = { state: "closed", failures: 0 };
    } else if (presetId === "preset-gh-429") {
      state.tool = "investigate_incident";
      state.role = "oncall_engineer";
      state.chaosSource = "github";
      state.chaosType = "rate_limit";
    } else if (presetId === "preset-open-circuit") {
      state.tool = "investigate_incident";
      state.role = "oncall_engineer";
      state.chaosSource = "github";
      state.chaosType = "open_circuit";
      state.breakers.github = { state: "open", failures: 3 };
    } else if (presetId === "preset-viewer-deny") {
      state.tool = "create_incident_ticket";
      state.role = "viewer";
      state.chaosSource = "none";
      state.chaosType = "none";
    } else if (presetId === "preset-sqli") {
      state.tool = "query_incident_metrics";
      state.role = "oncall_engineer";
      state.chaosSource = "none";
      state.chaosType = "none";
      state.securityOverride = "security:sqli_blocked";
    }
    syncControlsToState();
    runSimulation({ appendAudit: true, updateBreakers: true });
  }

  function bindSimulatorEvents() {
    document.querySelectorAll(".preset-bar .preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.id));
    });

    $("sim-tool").addEventListener("change", (ev) => {
      state.tool = ev.target.value;
      state.securityOverride = null;
      state.activePreset = null;
      syncControlsToState();
    });

    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.role = btn.dataset.role;
        state.securityOverride = null;
        state.activePreset = null;
        syncControlsToState();
      });
    });

    $("sim-chaos-source").addEventListener("change", (ev) => {
      state.chaosSource = ev.target.value;
      state.securityOverride = null;
      state.activePreset = null;
      syncControlsToState();
    });

    $("sim-chaos-type").addEventListener("change", (ev) => {
      state.chaosType = ev.target.value;
      state.securityOverride = null;
      state.activePreset = null;
      syncControlsToState();
    });

    $("btn-run-sim").addEventListener("click", () => {
      state.securityOverride = null;
      runSimulation({ appendAudit: true, updateBreakers: true });
    });

    $("btn-trip-circuit").addEventListener("click", () => {
      const target =
        state.chaosSource !== "none" ? state.chaosSource : "github";
      state.tool = "investigate_incident";
      state.role = "oncall_engineer";
      state.chaosSource = target;
      state.chaosType = "open_circuit";
      state.securityOverride = null;
      state.activePreset = target === "github" ? "preset-open-circuit" : null;
      state.breakers[target] = { state: "open", failures: 3 };
      syncControlsToState();
      runSimulation({ appendAudit: true, updateBreakers: true });
    });

    $("btn-reset-breakers").addEventListener("click", () => {
      for (const s of SOURCES) {
        state.breakers[s] = { state: "closed", failures: 0 };
      }
      if (state.chaosType === "open_circuit") {
        state.chaosSource = "none";
        state.chaosType = "none";
        state.activePreset = "preset-healthy";
      }
      syncControlsToState();
      runSimulation({ appendAudit: false, updateBreakers: false });
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => {
          const isCurrent = b === btn;
          b.classList.toggle("active", isCurrent);
          b.setAttribute("aria-selected", String(isCurrent));
        });
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.id === btn.dataset.panel);
        });
      });
    });
  }

  /* Eval Charts & Explorer */
  function getFilteredEvalCases() {
    const cases = state.snapshot.eval_report.results;
    if (state.evalFilter === "all") return cases;
    return cases.filter((c) => c.category === state.evalFilter);
  }

  function renderLatencyChart(cases) {
    const svg = $("chart-latency");
    svg.innerHTML = "";
    const width = 540;
    const height = 240;
    const pad = { top: 14, right: 16, bottom: 54, left: 48 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    const maxVal = Math.max(100, ...cases.map((c) => c.latency_ms)) * 1.1;

    // Horizontal grid lines
    const ticks = 4;
    for (let i = 0; i <= ticks; i += 1) {
      const val = (maxVal / ticks) * i;
      const y = pad.top + plotH - (val / maxVal) * plotH;
      svg.appendChild(
        svgEl("line", { x1: pad.left, y1: y, x2: width - pad.right, y2: y, stroke: "#eceae4" })
      );
      svg.appendChild(
        svgEl(
          "text",
          {
            x: pad.left - 8,
            y: y + 4,
            "text-anchor": "end",
            "font-size": 10,
            "font-family": "IBM Plex Mono, monospace",
            fill: "#6c757f",
          },
          String(Math.round(val))
        )
      );
    }

    const gap = 4;
    const barW = Math.max(8, (plotW - gap * (cases.length - 1)) / cases.length);
    cases.forEach((c, idx) => {
      const barH = Math.max(2, (c.latency_ms / maxVal) * plotH);
      const x = pad.left + idx * (barW + gap);
      const y = pad.top + plotH - barH;
      const fill = STATUS_COLOR[c.status] || "#525b65";
      const rect = svgEl("rect", {
        x,
        y,
        width: barW,
        height: barH,
        rx: 2,
        fill,
        opacity: state.selectedCaseId && state.selectedCaseId !== c.id ? "0.45" : "0.92",
        style: "cursor:pointer",
      });
      rect.appendChild(svgEl("title", {}, `${c.id}: ${c.latency_ms} ms (${c.status})`));
      rect.addEventListener("click", () => {
        state.selectedCaseId = c.id;
        renderEvals();
      });
      svg.appendChild(rect);

      const label = c.id.replace(/^(norm|fault|sec)_/, "").slice(0, 6);
      svg.appendChild(
        svgEl(
          "text",
          {
            x: x + barW / 2,
            y: pad.top + plotH + 12,
            "text-anchor": "end",
            transform: `rotate(-38 ${x + barW / 2} ${pad.top + plotH + 12})`,
            "font-size": 9,
            "font-family": "IBM Plex Mono, monospace",
            fill: "#525b65",
          },
          label
        )
      );
    });
  }

  function renderPayloadChart(cases) {
    const svg = $("chart-payload");
    svg.innerHTML = "";
    const width = 540;
    const height = 240;
    const pad = { top: 14, right: 16, bottom: 54, left: 52 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    const cap = state.snapshot.metadata.max_payload_bytes;
    const spillover = state.snapshot.metadata.spillover_limit_bytes;
    const maxVal = 11000;

    for (const val of [0, 3000, 6000, 9500, 10240]) {
      const y = pad.top + plotH - (val / maxVal) * plotH;
      const isCap = val === cap;
      const isSpill = val === spillover;
      svg.appendChild(
        svgEl("line", {
          x1: pad.left,
          y1: y,
          x2: width - pad.right,
          y2: y,
          stroke: isCap ? "#14171a" : isSpill ? "#be123c" : "#eceae4",
          "stroke-dasharray": isSpill ? "4 3" : isCap ? "6 3" : "none",
          "stroke-width": isCap || isSpill ? "1.2" : "1",
        })
      );
      if (!isCap) {
        svg.appendChild(
          svgEl(
            "text",
            {
              x: pad.left - 8,
              y: y + 4,
              "text-anchor": "end",
              "font-size": 9.5,
              "font-family": "IBM Plex Mono, monospace",
              fill: isSpill ? "#be123c" : "#6c757f",
            },
            fmtNum(val)
          )
        );
      }
    }

    const gap = 4;
    const barW = Math.max(8, (plotW - gap * (cases.length - 1)) / cases.length);
    cases.forEach((c, idx) => {
      const barH = Math.max(2, (c.payload_bytes / maxVal) * plotH);
      const x = pad.left + idx * (barW + gap);
      const y = pad.top + plotH - barH;
      const fill = c.payload_bytes > cap * 0.85 ? "#b45309" : "#1d4ed8";
      const rect = svgEl("rect", {
        x,
        y,
        width: barW,
        height: barH,
        rx: 2,
        fill,
        opacity: state.selectedCaseId && state.selectedCaseId !== c.id ? "0.45" : "0.88",
        style: "cursor:pointer",
      });
      rect.appendChild(svgEl("title", {}, `${c.id}: ${fmtNum(c.payload_bytes)} B`));
      rect.addEventListener("click", () => {
        state.selectedCaseId = c.id;
        renderEvals();
      });
      svg.appendChild(rect);

      const label = c.id.replace(/^(norm|fault|sec)_/, "").slice(0, 6);
      svg.appendChild(
        svgEl(
          "text",
          {
            x: x + barW / 2,
            y: pad.top + plotH + 12,
            "text-anchor": "end",
            transform: `rotate(-38 ${x + barW / 2} ${pad.top + plotH + 12})`,
            "font-size": 9,
            "font-family": "IBM Plex Mono, monospace",
            fill: "#525b65",
          },
          label
        )
      );
    });
  }

  function renderEvals() {
    const cases = getFilteredEvalCases();
    renderLatencyChart(cases);
    renderPayloadChart(cases);

    const tbody = $("eval-tbody");
    tbody.innerHTML = "";
    for (const c of cases) {
      const tr = document.createElement("tr");
      tr.className = `clickable ${state.selectedCaseId === c.id ? "selected" : ""}`;
      tr.dataset.caseId = c.id;
      tr.innerHTML =
        `<td class="mono">${escapeHtml(c.id)}</td>` +
        `<td><span class="badge neutral">${escapeHtml(c.category)}</span></td>` +
        `<td class="mono">${escapeHtml(c.tool)}</td>` +
        `<td><span class="badge ${c.status}">${escapeHtml(c.status)}</span></td>` +
        `<td class="num">${c.latency_ms.toFixed(1)}</td>` +
        `<td class="num">${fmtNum(c.payload_bytes)}</td>` +
        `<td class="num">${c.checks_passed}/${c.checks_total}</td>` +
        `<td><span class="badge pass">${c.passed ? "PASS" : "FAIL"}</span></td>`;
      tr.addEventListener("click", () => {
        state.selectedCaseId = state.selectedCaseId === c.id ? null : c.id;
        renderEvals();
      });
      tbody.appendChild(tr);
    }

    const detail = $("eval-detail");
    const chosen = cases.find((c) => c.id === state.selectedCaseId);
    if (!chosen) {
      detail.hidden = true;
      detail.innerHTML = "";
      return;
    }
    detail.hidden = false;
    detail.innerHTML =
      `<div>` +
      `<h4>${escapeHtml(chosen.id)}</h4>` +
      `<p>${escapeHtml(chosen.description || "Declarative evaluation case.")}</p>` +
      `</div>` +
      `<div class="kv-list">` +
      `<div class="kv-row"><span class="kv-key">Expected / actual</span><span class="kv-val">${escapeHtml(chosen.expected_status)} / ${escapeHtml(chosen.status)}</span></div>` +
      `<div class="kv-row"><span class="kv-key">Assertions passed</span><span class="kv-val">${chosen.checks_passed} of ${chosen.checks_total}</span></div>` +
      `<div class="kv-row"><span class="kv-key">Latency / Payload</span><span class="kv-val">${chosen.latency_ms.toFixed(1)} ms · ${fmtNum(chosen.payload_bytes)} B</span></div>` +
      `</div>`;
  }

  function bindEvalEvents() {
    document.querySelectorAll(".filter-bar .preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.evalFilter = btn.dataset.category;
        state.selectedCaseId = null;
        document.querySelectorAll(".filter-bar .preset-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderEvals();
      });
    });
  }

  /* 4-Act Replay */
  function renderReplay() {
    const acts = state.snapshot.demo_acts;
    const act = acts[state.replayIndex];
    if (!act) return;

    document.querySelectorAll(".act-tab").forEach((btn, idx) => {
      btn.classList.toggle("active", idx === state.replayIndex);
    });

    $("replay-cli").textContent = act.cli_output;
    const side = $("replay-side");
    const statusBadge = `<span class="badge ${act.status}">${escapeHtml(act.status)}</span>`;

    let bodyHtml = "";
    if (act.audit_entries && act.audit_entries.length > 0) {
      bodyHtml = `<pre class="code-block" style="max-height:260px;">${escapeHtml(
        act.audit_entries.map((e) => JSON.stringify(e)).join("\n")
      )}</pre>`;
    }

    side.innerHTML =
      `<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;">` +
      `<h3>Act ${act.act}: ${escapeHtml(act.title)}</h3>${statusBadge}</div>` +
      `<p>${escapeHtml(act.subtitle)}</p>` +
      `<div class="kv-list">` +
      `<div class="kv-row"><span class="kv-key">Payload bytes</span><span class="kv-val">${fmtNum(act.payload_bytes)} B</span></div>` +
      `<div class="kv-row"><span class="kv-key">Audit entries</span><span class="kv-val">${act.audit_entries.length}</span></div>` +
      `</div>` +
      `<div style="font-size:11.5px;font-family:var(--font-mono);text-transform:uppercase;letter-spacing:0.04em;color:var(--ink-muted);">logs/audit.jsonl record(s)</div>` +
      bodyHtml;
  }

  function stopReplayTimer() {
    if (state.replayTimer !== null) {
      clearInterval(state.replayTimer);
      state.replayTimer = null;
      $("btn-replay-play").textContent = "Play";
    }
  }

  function bindReplayEvents() {
    document.querySelectorAll(".act-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        stopReplayTimer();
        state.replayIndex = Number(btn.dataset.act);
        renderReplay();
      });
    });

    $("btn-replay-prev").addEventListener("click", () => {
      stopReplayTimer();
      state.replayIndex = (state.replayIndex + 3) % 4;
      renderReplay();
    });

    $("btn-replay-next").addEventListener("click", () => {
      stopReplayTimer();
      state.replayIndex = (state.replayIndex + 1) % 4;
      renderReplay();
    });

    $("btn-replay-play").addEventListener("click", () => {
      if (state.replayTimer !== null) {
        stopReplayTimer();
        return;
      }
      $("btn-replay-play").textContent = "Pause";
      state.replayTimer = setInterval(() => {
        state.replayIndex = (state.replayIndex + 1) % 4;
        renderReplay();
      }, 2800);
    });
  }

  async function init() {
    try {
      const resp = await fetch("./data/snapshot.json", { cache: "no-cache" });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} loading ./data/snapshot.json`);
      }
      state.snapshot = await resp.json();
    } catch (err) {
      showLoadError(`Could not load snapshot data: ${err.message}`);
      return;
    }

    populateMetricsAndMeta(state.snapshot);
    populateToolSelect(state.snapshot.tools);
    bindSimulatorEvents();
    bindEvalEvents();
    bindReplayEvents();

    syncControlsToState();
    runSimulation({ appendAudit: true, updateBreakers: true });
    renderEvals();
    renderReplay();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
