"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// gui/init.ts
var init_exports = {};
__export(init_exports, {
  default: () => init_default
});
module.exports = __toCommonJS(init_exports);
var import_plugin = __toESM(require("@opencode/plugin"), 1);
var import_ui = __toESM(require("@opencode/ui"), 1);

// gui/format.js
function sortNodes(nodes) {
  const list = Array.isArray(nodes) ? [...nodes] : [];
  return list.sort((left, right) => {
    const leftOnline = Boolean(left?.online);
    const rightOnline = Boolean(right?.online);
    if (leftOnline !== rightOnline) return leftOnline ? -1 : 1;
    return String(left?.name || "").localeCompare(String(right?.name || ""));
  });
}
function grantLabel(snapshot) {
  if (!snapshot) return "no access";
  if (snapshot.grantAll || snapshot.defaultAccess === "all") return "all nodes";
  const names = Array.isArray(snapshot.grantNodes) ? snapshot.grantNodes : [];
  if (names.length === 0) return "no access";
  if (names.length === 1) return names[0];
  return `${names.length} nodes`;
}
function isGranted(snapshot, node) {
  if (!snapshot || !node) return false;
  if (snapshot.grantAll || snapshot.defaultAccess === "all") return true;
  const names = Array.isArray(snapshot.grantNodes) ? snapshot.grantNodes : [];
  return names.includes(node.name);
}
function fileEnabled(snapshot, node) {
  if (!snapshot || !node) return false;
  const names = Array.isArray(snapshot.fileNodes) ? snapshot.fileNodes : [];
  return names.includes(node.name);
}
function nodeMeta(node) {
  const version = node?.agent_version ? String(node.agent_version) : "";
  const labels = node?.labels && typeof node.labels === "object" ? Object.entries(node.labels).map(([key, value]) => `${key}=${value}`).join(" ") : "";
  return [version, labels].filter(Boolean).join(" \xB7 ");
}
function statusLabel(node) {
  if (!node) return "unknown";
  if (node.status && node.status !== "active") return String(node.status);
  return node.online ? "online" : "offline";
}
function statusColor(node) {
  if (!node) return "#94a3b8";
  if (node.status && node.status !== "active") return "#f59e0b";
  return node.online ? "#22c55e" : "#94a3b8";
}
function expiryLabel(expiresAt, now = Date.now()) {
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) {
    return "no expiry";
  }
  const millis = expiresAt * 1e3;
  if (millis <= now) return "expired";
  const date = new Date(millis);
  return `expires ${date.toISOString().slice(0, 10)}`;
}
function freezeLabel(freeze) {
  if (!freeze || !freeze.state) return "freeze unknown";
  if (freeze.state === "on") return "frozen";
  if (freeze.state === "off") return "open";
  const output = String(freeze.output || "").toLowerCase();
  if (output.includes("frozen: true") || output.includes("frozen true")) {
    return "frozen";
  }
  if (output.includes("frozen: false") || output.includes("frozen false")) {
    return "open";
  }
  return "freeze unknown";
}
function isFrozen(label) {
  return label === "frozen";
}
function errorMessage(error) {
  if (!error) return "";
  if (typeof error === "string") return error;
  const nested = error.denied?.message || error.failed?.message || error.error?.message;
  if (nested) return String(nested);
  if (error.message) return String(error.message);
  return "Tethergate request failed";
}

// gui/init.ts
var cache = /* @__PURE__ */ new Map();
var requested = /* @__PURE__ */ new Set();
function spawn(callback) {
  if (typeof task !== "undefined" && task && typeof task.spawn === "function") {
    task.spawn(callback);
  } else {
    void callback();
  }
}
var init_default = import_plugin.default.defineWindow((ctx) => {
  const Server = ctx.GetService("Server");
  const changed = ctx.CreateSignal();
  async function load(sessionId, force) {
    if (!sessionId) return;
    const previous = cache.get(sessionId) || {};
    cache.set(sessionId, { ...previous, loading: true, error: void 0 });
    changed.Fire();
    try {
      const snapshotRes = await Server.RpcAsync("tethergate", "snapshot", { sessionID: sessionId });
      if (!snapshotRes || snapshotRes.ok === false) {
        const detail = snapshotRes && (snapshotRes.json ?? snapshotRes.error ?? snapshotRes.text);
        throw detail || "Tethergate request failed";
      }
      let freeze = null;
      try {
        const freezeRes = await Server.RpcAsync("tethergate", "freeze", { sessionID: sessionId, state: "status" });
        if (freezeRes && freezeRes.ok !== false) freeze = freezeRes.json;
      } catch {
        freeze = null;
      }
      cache.set(sessionId, { snapshot: snapshotRes.json, freeze, loading: false });
    } catch (error) {
      if (force) {
        cache.set(sessionId, { ...previous, loading: false, error });
      } else {
        cache.set(sessionId, { ...previous, loading: false, error });
      }
    } finally {
      changed.Fire();
    }
  }
  function ensure(sessionId) {
    if (!sessionId || requested.has(sessionId)) return;
    requested.add(sessionId);
    spawn(() => load(sessionId, false));
  }
  ctx.AddPanel({
    id: "overview",
    title: "Tethergate",
    description: "Read-only Tethergate session access overview",
    first: true,
    mobile: { title: "Tethergate", order: 50, kind: "menu" },
    onFocus: (props) => ensure(props.sessionId),
    render: (view, props) => {
      const sessionId = props.sessionId;
      if (!sessionId) {
        return import_ui.default.col({ w: "full", pad: 16 }, [
          import_ui.default.text("No session selected.", { size: 12, color: "text-weak" })
        ]);
      }
      const state = cache.get(sessionId);
      if (!state) {
        ensure(sessionId);
        return view.Memo(
          "tethergate-overview",
          `${sessionId}:loading:${changed.Version()}`,
          () => import_ui.default.col({ w: "full", pad: 16, gap: 8, fill: "bg-base" }, [
            import_ui.default.text("Tethergate", { size: 18, weight: "semibold", color: "text-strong" }),
            import_ui.default.text("Loading Tethergate\u2026", { size: 12, color: "text-weak" })
          ])
        );
      }
      return view.Memo("tethergate-overview", `${sessionId}:${changed.Version()}`, () => {
        const snapshot = state.snapshot;
        const freeze = freezeLabel(state.freeze);
        const loading = !!state.loading;
        const children = [];
        const header = [
          import_ui.default.text("Tethergate", { size: 18, weight: "semibold", color: "text-strong" }),
          import_ui.default.spacer({ grow: 1 })
        ];
        if (snapshot || state.freeze) {
          header.push(import_ui.default.badge({ text: freeze, variant: isFrozen(freeze) ? "warning" : "neutral" }));
        }
        header.push(
          import_ui.default.button({
            text: loading ? "Refreshing\u2026" : "Refresh",
            size: "small",
            disabled: loading,
            onPress: view.Handler(async () => {
              await load(sessionId, true);
            })
          })
        );
        children.push(import_ui.default.row({ w: "full", gap: 8, align: "center" }, header));
        if (state.error) {
          children.push(import_ui.default.text(errorMessage(state.error), { size: 12, color: "status-danger", wrap: true }));
        }
        if (!snapshot && loading) {
          children.push(import_ui.default.text("Loading Tethergate\u2026", { size: 12, color: "text-weak" }));
        }
        if (snapshot) {
          const summary = `${grantLabel(snapshot)} \xB7 ${expiryLabel(snapshot?.expiresAt ?? null)}`;
          const summaryRow = [import_ui.default.text(summary, { size: 12, color: "text-weak", grow: 1, wrap: true })];
          if (isFrozen(freeze)) {
            summaryRow.push(import_ui.default.badge({ text: "commands blocked", variant: "warning" }));
          }
          children.push(import_ui.default.row({ w: "full", gap: 8, align: "center", wrap: true }, summaryRow));
          const nodes = sortNodes(snapshot.nodes || []);
          if (!nodes.length) {
            children.push(import_ui.default.text("No nodes are enrolled yet.", { size: 12, color: "text-weak" }));
          } else {
            const rows = [];
            nodes.forEach((node, index) => {
              if (index > 0) rows.push(import_ui.default.divider({ w: "full", color: "border-weak" }));
              const rowChildren = [
                import_ui.default.box({
                  w: 8,
                  h: 8,
                  radius: 999,
                  fill: import_ui.default.hex(statusColor(node)),
                  label: statusLabel(node)
                }),
                import_ui.default.col({ grow: 1, gap: 2 }, [
                  import_ui.default.text(node.name, { size: 13, weight: "medium", color: "text-strong" }),
                  import_ui.default.text(nodeMeta(node) || statusLabel(node), { size: 11, color: "text-weak", wrap: true })
                ])
              ];
              if (fileEnabled(snapshot, node)) {
                rowChildren.push(import_ui.default.badge({ text: "FILES", variant: "accent", mono: true }));
              }
              if (!isGranted(snapshot, node)) {
                rowChildren.push(import_ui.default.text("not granted", { size: 11, color: "text-weaker" }));
              }
              rows.push(import_ui.default.row({ w: "full", gap: 8, px: 10, py: 8, align: "center" }, rowChildren));
            });
            children.push(
              import_ui.default.col({ w: "full", gap: 0, border: "border-weak", borderWidth: 1, radius: 6, clip: true }, rows)
            );
          }
        }
        children.push(
          import_ui.default.text(
            "Manage access, file transfer, and the global freeze in the Tethergate web UI or with /tethergate.",
            { size: 11, color: "text-weaker", wrap: true }
          )
        );
        return import_ui.default.col({ w: "full", pad: 16, gap: 12, fill: "bg-base" }, children);
      });
    }
  });
});
