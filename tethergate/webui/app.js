const state = {
  token: sessionStorage.getItem("tethergate-token") || "",
  authRequired: false,
  data: null,
  tab: "overview",
  opencodeSessions: null,
  opencodeError: "",
  opencodeLoading: false,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value == null ? "" : String(value);
    else if (key === "html") node.innerHTML = value;
    else if (key.startsWith("data-")) node.setAttribute(key, value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function message(text, isError = false) {
  const box = $("#alert");
  box.textContent = text;
  box.classList.toggle("error", isError);
  box.hidden = !text;
  if (text) {
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
    window.clearTimeout(message.timer);
    message.timer = window.setTimeout(() => { box.hidden = true; }, 7000);
  }
}

function time(value) {
  if (!value) return "—";
  return new Date(value * 1000).toLocaleString();
}

function days(value) {
  if (value == null) return "—";
  return `${value}d`;
}

function badge(status) {
  return el("span", { class: `badge ${status || "unknown"}`, text: status || "unknown" });
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
  const text = await response.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { body = { error: text }; }
  if (response.status === 401) {
    showLogin();
    throw new Error("Authentication required");
  }
  if (!response.ok) throw new Error(body.error || response.statusText);
  return body;
}

function showLogin() {
  $("#login").hidden = false;
  $("#lock").hidden = true;
  $("#login-form input[name=token]").focus();
}

function hideLogin() {
  $("#login").hidden = true;
  $("#lock").hidden = !state.authRequired;
}

async function refresh() {
  const data = await api("/api/overview");
  state.data = data;
  render();
}

function card(label, value, detail) {
  return el("div", { class: "card" },
    el("span", { class: "label", text: label }),
    el("strong", { text: value }),
    el("span", { class: "muted", text: detail || "" }));
}

function renderAutoUpdate() {
  const data = state.data.auto_update || {};
  const preflight = data.preflight || {};
  const box = $("#auto-update-status");
  const actions = $("#auto-update-actions");
  clear(box);
  clear(actions);
  const stateLabel = data.state || (data.enabled ? "waiting" : "disabled");
  box.append(
    el("div", { class: "row tight" },
      badge(stateLabel),
      el("span", { class: "muted", text: `target ${data.version || "—"} · ${String(data.sha256 || "").slice(0, 12)}` })),
    el("p", { class: "muted", text: data.eligible_at
      ? `Eligible ${time(data.eligible_at)} · ${data.eligible_in_seconds || 0}s remaining`
      : "No rollout currently scheduled." }),
    el("p", { class: "muted", text: `Pending: ${(data.pending_nodes || []).join(", ") || "none"}${data.canary_name ? ` · canary: ${data.canary_name}` : ""}` }),
    el("p", { class: preflight.ok === false ? "error" : "muted", text: preflight.ok === false
      ? `Preflight failed: ${(preflight.errors || []).join("; ")}`
      : preflight.ok === true ? "Local preflight passed." : "Automatic updates are disabled." }),
  );
  if (data.last_error) box.append(el("p", { class: "error", text: data.last_error }));
  actions.append(
    el("button", {
      class: "small",
      text: data.paused ? "Resume" : "Pause",
      "data-action": data.paused ? "auto_update.resume" : "auto_update.pause",
    }),
    el("button", {
      class: "small danger",
      text: "Run now",
      "data-action": "auto_update.run",
      disabled: data.enabled !== true,
      title: data.enabled === true ? "" : "automatic updates are disabled",
    }),
  );
}

function renderFreeze() {
  const freeze = state.data.freeze || { frozen: false };
  const actions = $("#freeze-actions");
  const status = $("#freeze-status");
  clear(actions);
  clear(status);
  actions.append(el("button", {
    class: freeze.frozen ? "" : "danger",
    text: freeze.frozen ? "Reopen execution" : "Freeze execution",
    "data-action": "freeze.set",
    "data-frozen": freeze.frozen ? "false" : "true",
  }));
  status.append(el("p", {
    class: freeze.frozen ? "error" : "muted",
    text: freeze.frozen
      ? `Frozen: ${freeze.reason || "no reason recorded"}`
      : "Remote execution is open.",
  }));
}

function renderOverview() {
  const { status, fleet } = state.data;
  renderFreeze();
  renderAutoUpdate();
  const cards = $("#overview-cards");
  clear(cards);
  cards.append(
    card("Nodes online", `${status.nodes_online}/${status.nodes_active}`,
      `${status.nodes_revoked} revoked · ${status.nodes_quarantined} quarantined · ${status.nodes_retired} retired`),
    card("Session grants", String(status.session_grants), `default: ${status.session_default_access}`),
    card("Audit entries", String(status.audit_entries), `${status.audit_retention_days} day retention`),
    card("Daemon", status.version, `${Math.floor((status.uptime_seconds || 0) / 60)}m uptime`),
  );

  const info = $("#daemon-info");
  clear(info);
  const facts = [
    ["Bind", `${status.bind}:${status.https_port}`],
    ["Public host", status.public_host],
    ["Control", status.control_port],
    ["Socket", status.socket],
    ["CA fingerprint", status.ca_fingerprint ? status.ca_fingerprint.slice(0, 24) + "…" : "—"],
  ];
  for (const [label, value] of facts) {
    info.append(el("dt", { text: label }), el("dd", { text: value }));
  }

  const list = $("#fleet-list");
  clear(list);
  if (!fleet.length) {
    list.append(el("p", { class: "muted", text: "No fleet installers yet." }));
  }
  for (const token of fleet) {
    const row = el("div", { class: "list-row" },
      el("div", {},
        el("strong", { text: token.label || "(no label)" }),
        el("div", { class: "mono muted", text: token.id })),
      el("div", { class: "row tight" },
        el("span", { class: token.valid ? "badge active" : "badge revoked", text: token.valid ? "active" : "revoked" }),
        el("span", { class: "muted", text: `${token.uses}/${token.max_uses} uses` }),
        token.valid ? el("button", {
          class: "danger small",
          text: "Revoke",
          "data-action": "fleet.revoke",
          "data-id": token.id,
        }) : null,
        el("button", {
          class: "danger small",
          text: "Delete",
          "data-action": "fleet.delete",
          "data-id": token.id,
        })));
    list.append(row);
  }
}

function nodeActions(node) {
  const remove = el("button", {
    class: "small danger",
    text: "Delete",
    "data-action": "node.delete",
    "data-node": node.name,
  });
  if (node.status === "retired") return [remove];
  if (node.status === "revoked") {
    return [
      el("button", { class: "small", text: "Retire", "data-action": "node.retire", "data-node": node.name }),
      remove,
    ];
  }
  if (node.status === "quarantined") {
    return [
      el("button", { class: "small", text: "Reset", "data-action": "node.reset", "data-node": node.name }),
      el("button", { class: "small", text: "Retire", "data-action": "node.retire", "data-node": node.name }),
      remove,
    ];
  }
  return [
    el("button", { class: "small", text: "Labels", "data-action": "node.labels", "data-node": node.name }),
    el("button", { class: "small", text: "Rename", "data-action": "node.rename", "data-node": node.name }),
    el("button", { class: "small danger", text: "Revoke", "data-action": "node.revoke", "data-node": node.name }),
    el("button", { class: "small", text: "Update", "data-action": "node.update", "data-node": node.name }),
    el("button", { class: "small", text: "Rollback", "data-action": "node.rollback", "data-node": node.name }),
    el("button", { class: "small danger", text: "Uninstall", "data-action": "node.uninstall", "data-node": node.name }),
    remove,
  ];
}

function renderNodes() {
  const wrap = $("#nodes-list");
  clear(wrap);
  const nodes = state.data.nodes || [];
  const table = el("table", {},
    el("thead", {}, el("tr", {},
      ...["Node", "Labels", "Status", "Connection", "IP", "Cert", "Version", "Inventory", "Actions"].map((name) => el("th", { text: name })))),
    el("tbody", {}));
  for (const node of nodes) {
    const labels = Object.entries(node.labels || {}).map(([key, value]) => `${key}=${value}`).join(", ");
    const facts = node.facts || {};
    const inventory = facts.os
      ? `${facts.os} · ${facts.kernel || "?"} · ${facts.disk_free_bytes ? Math.round(facts.disk_free_bytes / 1073741824) + "G free" : "?"}`
      : "—";
    table.tBodies[0].append(el("tr", {},
      el("td", {}, el("strong", { text: node.name }), el("div", { class: "muted mono", text: node.hostname || "" })),
      el("td", { class: "muted", text: labels || "—" }),
      el("td", {}, badge(node.status)),
      el("td", {}, el("span", { class: node.online ? "dot online" : "dot offline" }), node.online ? "online" : "offline"),
      el("td", { class: "mono", text: node.connected_ip || "—" }),
      el("td", { text: days(node.cert_days_left) }),
      el("td", { text: node.agent_version || "—" }),
      el("td", { class: "muted", text: inventory }),
      el("td", { class: "actions" }, ...nodeActions(node))));
  }
  if (!nodes.length) wrap.append(el("p", { class: "muted", text: "No nodes enrolled yet." }));
  else wrap.append(table);
}

let modalSession = null;

function activeNodes() {
  return (state.data?.nodes || []).filter((node) => node.status === "active");
}

function renderSessionOptions() {
  const select = $("#modal-session-select");
  const manualField = $("#modal-manual-field");
  const hint = $("#session-picker-hint");
  const current = select.value;
  clear(select);
  if (state.opencodeLoading) {
    select.append(el("option", { value: "", text: "Loading sessions…" }));
    select.disabled = true;
    hint.textContent = "";
    return;
  }
  select.disabled = false;
  select.append(el("option", { value: "", text: "Select a session…" }));
  if (state.opencodeError) {
    select.append(el("option", { value: "__manual__", text: "OpenCode unavailable — enter an id" }));
    hint.textContent = state.opencodeError;
    hint.classList.add("error");
  } else {
    for (const session of state.opencodeSessions || []) {
      const label = `${session.title || "(untitled)"} · ${session.id}`;
      const option = el("option", { value: session.id, text: label });
      if (session.id === current) option.selected = true;
      select.append(option);
    }
    if (!(state.opencodeSessions || []).length) {
      select.append(el("option", { value: "__manual__", text: "No sessions found — enter an id" }));
    } else {
      select.append(el("option", { value: "__manual__", text: "Manual session id…" }));
    }
    hint.textContent = `${(state.opencodeSessions || []).length} OpenCode sessions loaded.`;
    hint.classList.remove("error");
  }
  if (current && [...select.options].some((option) => option.value === current)) select.value = current;
  manualField.hidden = select.value !== "__manual__" && !state.opencodeError;
}

function closeSessionModal() {
  $("#session-modal").hidden = true;
  modalSession = null;
}

function openSessionModal(sessionId) {
  const grant = sessionId
    ? (state.data.sessions || []).find((entry) => entry.session_id === sessionId)
    : null;
  const form = $("#session-form");
  form.reset();
  modalSession = grant ? grant.session_id : null;
  $("#session-modal").hidden = false;
  $("#session-modal-title").textContent = grant ? "Edit session access" : "Grant session access";
  $("#session-id-label").hidden = !grant;
  $("#session-id-label").textContent = grant ? grant.session_id : "";
  $("#session-picker-field").hidden = Boolean(grant);
  $("#session-picker-hint").hidden = Boolean(grant);
  $("#session-revoke").hidden = !grant || state.data?.access?.default === "all";
  $("#modal-all-nodes").checked = Boolean(grant?.all_nodes);
  const remaining = grant?.expires_at
    ? Math.max(0, Math.round(grant.expires_at - Date.now() / 1000))
    : 0;
  form.ttl_seconds.value = String(remaining);
  if (!grant) {
    state.opencodeSessions = null;
    renderSessionOptions();
    loadOpencodeSessions();
  }

  const names = new Set(grant?.node_names || []);
  const fileNames = new Set(grant?.file_node_names || []);
  const wrap = $("#modal-node-rows");
  clear(wrap);
  const nodes = activeNodes();
  for (const node of nodes) {
    const granted = Boolean(grant?.all_nodes) || names.has(node.name);
    const access = el("input", {
      type: "checkbox",
      "data-role": "access",
      "data-node": node.name,
      checked: granted,
    });
    access.disabled = Boolean(grant?.all_nodes);
    const files = el("input", {
      type: "checkbox",
      "data-role": "files",
      "data-node": node.name,
      checked: granted && fileNames.has(node.name),
    });
    files.disabled = !granted;
    access.addEventListener("change", () => {
      if (!access.checked) files.checked = false;
      files.disabled = !access.checked;
    });
    wrap.append(el("tr", {},
      el("td", {},
        el("span", { text: node.name }),
        el("span", { class: "muted", text: node.online ? " · online" : " · offline" })),
      el("td", {}, access),
      el("td", {}, files)));
  }
  if (!nodes.length) {
    wrap.append(el("tr", {}, el("td", { colspan: "3", class: "muted", text: "No active nodes." })));
  }
  $("#session-modal-hint").textContent =
    "File transfer is per node and covers both upload and download.";
  const focusable = form.querySelector("select, input:not([type=checkbox]), button:not(#session-close)");
  if (focusable) focusable.focus();
}

function readLabelSelector(value) {
  const labels = {};
  for (const item of value.split(",").map((part) => part.trim()).filter(Boolean)) {
    const index = item.indexOf("=");
    if (index < 1) return null;
    labels[item.slice(0, index).trim()] = item.slice(index + 1).trim();
  }
  return labels;
}

async function loadOpencodeSessions() {
  if (state.opencodeLoading) return;
  state.opencodeLoading = true;
  state.opencodeError = "";
  renderSessionOptions();
  try {
    const result = await api("/api/opencode/sessions");
    state.opencodeSessions = result.sessions || [];
  } catch (error) {
    state.opencodeSessions = [];
    state.opencodeError = error.message;
  } finally {
    state.opencodeLoading = false;
    renderSessionOptions();
  }
}

function renderSessions() {
  if (state.opencodeSessions === null && !state.opencodeLoading) loadOpencodeSessions();
  const sessions = state.data.sessions || [];
  $("#default-form select[name=mode]").value = state.data.access.default;
  const wrap = $("#sessions-list");
  clear(wrap);
  const table = el("table", {},
    el("thead", {}, el("tr", {},
      ...["Session", "Access", "Nodes", "Files", "Expires", "Actions"].map((name) => el("th", { text: name })))),
    el("tbody", {}));
  for (const grant of sessions) {
    const names = grant.node_names || grant.nodes || grant.node_ids || [];
    const fileNames = grant.file_node_names || [];
    const revoke = state.data?.access?.default === "all"
      ? null
      : el("button", {
        class: "small danger",
        text: "Revoke",
        "data-action": "session.revoke",
        "data-session": grant.session_id,
      });
    if (revoke) revoke.addEventListener("click", (event) => event.stopPropagation());
    const row = el("tr", {
      class: "clickable",
      tabindex: "0",
      "data-session": grant.session_id,
    },
      el("td", { class: "mono", text: grant.session_id }),
      el("td", { text: grant.all_nodes ? "all nodes" : "selected" }),
      el("td", { text: grant.all_nodes ? "*" : names.join(", ") }),
      el("td", { text: fileNames.length ? fileNames.join(", ") : "off" }),
      el("td", { text: grant.expires_at ? time(grant.expires_at) : "never" }),
      el("td", { class: "actions" }, revoke || el("span", { class: "muted", text: "default open" })));
    row.addEventListener("click", () => openSessionModal(grant.session_id));
    row.addEventListener("keydown", (event) => {
      if (event.target !== event.currentTarget) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openSessionModal(grant.session_id);
      }
    });
    table.tBodies[0].append(row);
  }
  if (!sessions.length) wrap.append(el("p", { class: "muted", text: "No session grants." }));
  else wrap.append(table);
}

function renderAudit() {
  const chain = state.data.chain || {};
  const box = $("#chain");
  clear(box);
  box.append(
    el("h2", { text: chain.valid ? "Chain valid" : "Chain problem" }),
    el("p", { class: "muted", text: `${chain.entries ?? "?"} entries${chain.bad_id ? ` · bad entry ${chain.bad_id}` : ""}` }),
    el("pre", { class: "command", text: JSON.stringify(chain, null, 2) }));

  const wrap = $("#audit-list");
  clear(wrap);
  const rows = state.data.audit || [];
  const table = el("table", {},
    el("thead", {}, el("tr", {},
      ...["Time", "Actor", "Action", "Outcome", "Node", "Payload"].map((name) => el("th", { text: name })))),
    el("tbody", {}));
  for (const entry of rows) {
    table.tBodies[0].append(el("tr", {},
      el("td", { text: time(entry.ts) }),
      el("td", { text: entry.actor || "—" }),
      el("td", { class: "mono", text: entry.action || "—" }),
      el("td", { text: entry.outcome || "—" }),
      el("td", { class: "mono", text: entry.node_id || "—" }),
      el("td", { class: "payload", text: JSON.stringify(entry.payload || {}) })));
  }
  if (!rows.length) wrap.append(el("p", { class: "muted", text: "No audit entries." }));
  else wrap.append(table);
}

function render() {
  if (!state.data) return;
  $$(".panel").forEach((panel) => { panel.hidden = panel.id !== state.tab; });
  $$("#tabs button").forEach((button) => button.classList.toggle("active", button.dataset.tab === state.tab));
  if (state.tab === "overview") renderOverview();
  if (state.tab === "nodes") renderNodes();
  if (state.tab === "sessions") renderSessions();
  if (state.tab === "audit") renderAudit();
}

function showCommand(command, target = "command-output") {
  const box = $(`#${target}`);
  box.textContent = command;
  box.hidden = false;
  box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function run(action, payload, confirmation, target = "command-output") {
  if (confirmation && !window.confirm(confirmation)) return;
  try {
    const result = await api("/api/action", {
      method: "POST",
      body: JSON.stringify({ action, ...payload }),
    });
    const data = result.data || {};
    if (data.command) showCommand(data.command, target);
    const windows = $(`#${target}-windows`);
    if (windows) {
      if (data.windows_command) {
        showCommand(
          `# Windows: run in an elevated PowerShell\n${data.windows_command}`,
          `${target}-windows`,
        );
      } else {
        windows.hidden = true;
      }
    }
    if (result.data && result.data.ok === false) {
      throw new Error(result.data.error || "operation failed");
    }
    message("Done");
    await refresh();
  } catch (error) {
    message(error.message, true);
  }
}

async function withSubmitGuard(form, action) {
  const button = form.querySelector("button[type=submit]") || form.querySelector("button");
  if (button) button.disabled = true;
  try {
    return await action();
  } finally {
    if (button) button.disabled = false;
  }
}

function wire() {
  $("#tabs").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-tab]");
    if (!button) return;
    state.tab = button.dataset.tab;
    if (state.tab === "sessions") state.opencodeSessions = null;
    render();
  });

  $("#fleet-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    withSubmitGuard(form, async () => {
      await run("fleet.add", {
        label: form.label.value.trim(),
        max_uses: Number(form.max_uses.value) || 50,
        ttl_seconds: 3600,
      });
      form.reset();
      form.max_uses.value = 50;
    });
  });

  $("#node-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    run("node.add", { name: form.name.value.trim() }, null, "node-output");
    form.reset();
  });

  $("#bulk-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    withSubmitGuard(form, () => bulkExec(form));
  });

  async function bulkExec(form) {
    const labels = {};
    for (const item of form.labels.value.split(",").map((value) => value.trim()).filter(Boolean)) {
      const index = item.indexOf("=");
      if (index < 1) {
        message("Labels must use key=value pairs.", true);
        return;
      }
      labels[item.slice(0, index).trim()] = item.slice(index + 1).trim();
    }
    if (!Object.keys(labels).length) {
      message("Enter at least one label selector.", true);
      return;
    }
    const output = $("#bulk-output");
    const command = form.command.value.trim();
    api("/api/action", {
      method: "POST",
      body: JSON.stringify({ action: "bulk.exec", labels, command, timeout_seconds: 30 }),
    }).then((result) => {
      const rows = result.data?.results || [];
      output.hidden = false;
      output.textContent = rows.map((row) =>
        `${row.node}: ${row.allowed === false ? `denied: ${row.reason || row.error || "refused"}` : `exit=${row.exit_code}${row.stderr ? ` stderr=${row.stderr.trim()}` : ""}\n${row.stdout || ""}`}`,
      ).join("\n");
      if (rows.some((row) => row.allowed === false || row.exit_code !== 0)) {
        message("Bulk command completed with failures.", true);
      } else {
        message("Done");
      }
      refresh();
    }).catch((error) => message(error.message, true));
  }

  $("#file-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const output = $("#file-output");
    output.hidden = false;
    output.textContent = "Working…";
    try {
      if (form.mode.value === "file.get") {
        const result = await api("/api/action", {
          method: "POST",
          body: JSON.stringify({ action: "file.get", node: form.node.value.trim(), path: form.path.value.trim() }),
        });
        output.textContent = JSON.stringify(result.data, null, 2);
        return;
      }
      const result = await api("/api/action", {
        method: "POST",
        body: JSON.stringify({
          action: "file.put",
          node: form.node.value.trim(),
          path: form.path.value.trim(),
          content_base64: form.content.value.trim(),
        }),
      });
      output.textContent = JSON.stringify(result.data, null, 2);
    } catch (error) {
      output.textContent = error.message;
    }
  });

  $("#session-new").addEventListener("click", () => openSessionModal(null));

  $("#modal-session-select").addEventListener("change", (event) => {
    const manual = event.currentTarget.value === "__manual__";
    $("#modal-manual-field").hidden = !manual;
    if (manual) $("#modal-session-manual").focus();
  });

  $("#modal-all-nodes").addEventListener("change", (event) => {
    const all = event.currentTarget.checked;
    for (const access of $$("#modal-node-rows input[data-role=access]")) {
      const files = access.closest("tr").querySelector("input[data-role=files]");
      if (all) {
        if (access.dataset.previous === undefined) {
          access.dataset.previous = access.checked ? "1" : "0";
        }
        access.checked = true;
      } else {
        access.checked = access.dataset.previous === "1";
      }
      access.disabled = all;
      if (all) {
        files.disabled = false;
      } else {
        if (!access.checked) files.checked = false;
        files.disabled = !access.checked;
      }
    }
  });

  $("#session-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const manual = form.session_id.value === "__manual__" || !form.session_id.value;
    const sessionId = modalSession || (manual ? form.session_manual.value.trim() : form.session_id.value);
    if (!sessionId) {
      message("Choose an OpenCode session or enter a session id.", true);
      return;
    }
    const allNodes = form.all_nodes.checked;
    const nodes = allNodes
      ? []
      : $$("#modal-node-rows input[data-role=access]")
          .filter((box) => box.checked)
          .map((box) => box.dataset.node);
    const fileNodes = $$("#modal-node-rows input[data-role=files]")
      .filter((box) => box.checked && !box.disabled)
      .map((box) => box.dataset.node);
    const labels = allNodes ? {} : readLabelSelector(form.labels.value);
    if (labels === null) {
      message("Labels must use key=value pairs.", true);
      return;
    }
    if (!allNodes && !nodes.length && !Object.keys(labels).length) {
      message("Select at least one node, enter a label selector, or choose All nodes.", true);
      return;
    }
    try {
      await api("/api/action", {
        method: "POST",
        body: JSON.stringify({
          action: "session.grant",
          session_id: sessionId,
          nodes,
          labels,
          all_nodes: allNodes,
          file_nodes: fileNodes,
          ttl_seconds: Number(form.ttl_seconds.value) || 0,
        }),
      });
      closeSessionModal();
      message("Done");
      await refresh();
    } catch (error) {
      message(error.message, true);
    }
  });

  $("#session-cancel").addEventListener("click", closeSessionModal);
  $("#session-close").addEventListener("click", closeSessionModal);
  $("#session-modal").addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      closeSessionModal();
      return;
    }
    if (event.key !== "Tab") return;
    const items = [...$("#session-modal").querySelectorAll(
      "button, input, select, textarea, a[href]",
    )].filter((item) => !item.disabled && !item.hidden && item.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  $("#session-modal").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeSessionModal();
  });

  $("#session-revoke").addEventListener("click", async () => {
    if (!modalSession) return;
    if (!window.confirm("Revoke this session's node access?")) return;
    try {
      await api("/api/action", {
        method: "POST",
        body: JSON.stringify({ action: "session.revoke", session_id: modalSession }),
      });
      closeSessionModal();
      message("Done");
      await refresh();
    } catch (error) {
      message(error.message, true);
    }
  });

  $("#default-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const mode = event.currentTarget.mode.value;
    run("default.set", { mode, confirm: true },
      mode === "all" ? "Allow every new session to access every node?" : "");
  });

  $("#verify-chain").addEventListener("click", () => run("audit.verify", {}));

  $("#audit-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const query = new URLSearchParams();
    for (const key of ["node", "session_id", "action", "outcome", "actor"]) {
      if (form[key].value.trim()) query.set(key, form[key].value.trim());
    }
    try {
      const data = await api(`/api/audit/search?${query}`);
      state.data.audit = data.entries || [];
      renderAudit();
    } catch (error) {
      message(error.message, true);
    }
  });

  for (const button of $$("button[data-export]")) {
    button.addEventListener("click", async () => {
      const format = button.dataset.export;
      try {
        const form = $("#audit-form");
        const query = new URLSearchParams({ limit: "1000" });
        for (const key of ["node", "session_id", "action", "outcome", "actor"]) {
          if (form[key].value.trim()) query.set(key, form[key].value.trim());
        }
        const result = await api(`/api/audit/search?${query}`);
        const entries = result.entries || [];
        let body;
        if (format === "json") {
          body = JSON.stringify(entries, null, 2);
        } else {
          const fields = ["id", "ts", "actor", "node_id", "session_id", "action", "outcome", "payload"];
          const quote = (value) => `"${String(value == null ? "" : value).replaceAll('"', '""')}"`;
          body = [fields.join(",")]
            .concat(entries.map((entry) => fields.map((key) =>
              quote(key === "payload" ? JSON.stringify(entry[key] || {}) : entry[key])).join(",")))
            .join("\n");
        }
        const blob = new Blob([body], { type: format === "csv" ? "text/csv" : "application/json" });
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = `tethergate-audit.${format}`;
        link.click();
        URL.revokeObjectURL(link.href);
      } catch (error) {
        message(error.message, true);
      }
    });
  }

  document.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button || button.closest("form")) return;
    const action = button.dataset.action;
    const node = button.dataset.node;
    if (action === "node.labels") {
      const text = window.prompt(`Labels for ${node} as key=value pairs, comma separated:`, "");
      if (text === null) return;
      const labels = {};
      for (const item of text.split(",").map((value) => value.trim()).filter(Boolean)) {
        const index = item.indexOf("=");
        if (index < 1) {
          message("Labels must use key=value pairs.", true);
          return;
        }
        labels[item.slice(0, index).trim()] = item.slice(index + 1).trim();
      }
      run(action, { node, labels });
      return;
    }
    if (action === "node.rename") {
      const name = window.prompt(`Rename ${node} to:`, node);
      if (name && name.trim()) run(action, { node, name: name.trim() });
      return;
    }
    if (action === "node.retire") {
      run(action, { node, confirm: true }, `Retire ${node}? This is irreversible and frees its name.`);
      return;
    }
    if (action === "node.revoke") {
      run(action, { node }, `Revoke ${node}? Its agent is disconnected and must be re-enrolled.`);
      return;
    }
    if (action === "node.uninstall") {
      run(action, { node, confirm: true }, `Remove the agent from ${node}? The server record remains.`);
      return;
    }
    if (action === "node.delete") {
      run(action, { node, confirm: true }, `Delete ${node} and remove its record? This cannot be undone.`);
      return;
    }
    if (action === "fleet.revoke") {
      run(action, { id: button.dataset.id }, `Revoke fleet installer ${button.dataset.id}?`);
      return;
    }
    if (action === "fleet.delete") {
      run(action, { id: button.dataset.id, confirm: true }, `Delete fleet installer ${button.dataset.id}? This cannot be undone.`);
      return;
    }
    if (action === "auto_update.pause") {
      const reason = window.prompt("Pause automatic agent updates. Reason:", "paused by operator");
      if (reason === null) return;
      run(action, { reason });
      return;
    }
    if (action === "freeze.set") {
      const frozen = button.dataset.frozen === "true";
      const reason = frozen ? window.prompt("Freeze all remote execution. Reason:", "operator freeze") : "";
      if (frozen && reason === null) return;
      run(action, { frozen, reason: reason || "" },
        frozen ? "Freeze all remote execution now?" : "");
      return;
    }
    if (action === "auto_update.resume") {
      run(action, {});
      return;
    }
    if (action === "auto_update.run") {
      run(action, { confirm: true }, "Start the automatic agent rollout now, skipping the safety delay?");
      return;
    }
    if (action === "session.revoke") {
      run(action, { session_id: button.dataset.session }, "Revoke this session's access?");
      return;
    }
    run(action, { node });
  });

  $("#login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    state.token = event.currentTarget.token.value.trim();
    state.opencodeSessions = null;
    state.opencodeError = "";
    sessionStorage.setItem("tethergate-token", state.token);
    try {
      await refresh();
      hideLogin();
    } catch (error) {
      state.token = "";
      sessionStorage.removeItem("tethergate-token");
      message(error.message, true);
    }
  });

  $("#lock").addEventListener("click", () => {
    state.token = "";
    sessionStorage.removeItem("tethergate-token");
    state.data = null;
    state.opencodeSessions = null;
    state.opencodeError = "";
    showLogin();
  });
}

async function init() {
  wire();
  try {
    const config = await fetch("/api/config").then((response) => response.json());
    state.authRequired = Boolean(config.auth_required);
    $("#version").textContent = config.version ? `v${config.version}` : "";
    if (state.authRequired && !state.token) {
      showLogin();
      return;
    }
    hideLogin();
    await refresh();
  } catch (error) {
    message(error.message, true);
    showLogin();
  }
}

document.addEventListener("DOMContentLoaded", init);
