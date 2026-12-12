// Tethergate's OpenCode GUI panel.
//
// Reads the session's grant, node list, and freeze state through the plugin's
// RPC contract and renders a read-only overview in the session side region.
// Changes are made in the Tethergate web UI or with /tethergate.

import { For, Show, createSignal } from "solid-js"
import { Panel, Plugin, createLatest } from "@opencode/plugin/gui"
import { Tethergate } from "../rpc.js"
import {
  errorMessage,
  expiryLabel,
  fileEnabled,
  freezeLabel,
  grantLabel,
  isFrozen,
  isGranted,
  nodeMeta,
  sortNodes,
  statusColor,
  statusLabel,
} from "./format.js"

const styles = {
  root: "display:flex;flex-direction:column;gap:10px;padding:12px;height:100%;box-sizing:border-box;font-size:12px;line-height:1.45;overflow:auto",
  head: "display:flex;align-items:center;gap:8px",
  title:
    "font-size:11px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;opacity:.75",
  badge: "border:1px solid rgba(127,127,127,.35);border-radius:999px;padding:1px 8px;font-size:11px;opacity:.85",
  refresh:
    "margin-left:auto;border:1px solid rgba(127,127,127,.35);background:transparent;color:inherit;border-radius:6px;padding:3px 9px;font:inherit;cursor:pointer",
  summary: "display:flex;flex-wrap:wrap;gap:6px;align-items:center;opacity:.8",
  list: "border:1px solid rgba(127,127,127,.25);border-radius:8px;overflow:hidden",
  row: "display:flex;align-items:center;gap:8px;padding:7px 9px;border-top:1px solid rgba(127,127,127,.16)",
  dot: "width:7px;height:7px;border-radius:50%;flex:none",
  body: "flex:1;min-width:0",
  name: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap",
  meta:
    "opacity:.55;font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap",
  tag: "border:1px solid rgba(127,127,127,.35);border-radius:5px;padding:0 5px;font-size:10px;opacity:.85;text-transform:uppercase;letter-spacing:.06em",
  notGranted: "font-size:11px;opacity:.45",
  muted: "opacity:.6",
  error: "color:#ef4444;white-space:pre-wrap",
  empty:
    "border:1px dashed rgba(127,127,127,.35);border-radius:8px;padding:12px;opacity:.7",
  hint: "opacity:.5;font-size:11px;margin-top:auto",
}

function rowStyle(index) {
  return index === 0 ? styles.row.replace("border-top:1px solid rgba(127,127,127,.16)", "border-top:none") : styles.row
}

function TethergateOverview(props) {
  const [revision, setRevision] = createSignal(0)
  const source = () => {
    const id = props.session.id
    return id ? `${id}:${revision()}` : undefined
  }
  const result = createLatest(source, async (_key, signal) => {
    const sessionID = props.session.id
    const rpc = props.ctx.client.rpc(Tethergate)
    const [snapshot, freeze] = await Promise.all([
      rpc.snapshot({ sessionID }),
      rpc.freeze({ sessionID, state: "status" }).catch(() => null),
    ])
    if (signal.aborted) throw new Error("cancelled")
    return { snapshot, freeze }
  })
  const freeze = () => freezeLabel(result.latest?.freeze)
  const summary = () => {
    const snapshot = result.latest?.snapshot
    return `${grantLabel(snapshot)} · ${expiryLabel(snapshot?.expiresAt ?? null)}`
  }
  return (
    <div style={styles.root}>
      <div style={styles.head}>
        <span style={styles.title}>Tethergate</span>
        <span style={styles.badge}>{freeze()}</span>
        <button
          type="button"
          style={styles.refresh}
          onClick={() => setRevision((value) => value + 1)}
          disabled={result.loading}
        >
          {result.loading ? "Loading" : "Refresh"}
        </button>
      </div>

      <Show when={props.session.pending}>
        <div style={styles.muted}>Waiting for the session to finish loading.</div>
      </Show>

      <Show when={!props.session.pending && result.error}>
        <div style={styles.error}>{errorMessage(result.error)}</div>
      </Show>

      <Show when={!result.latest && !result.error && result.loading}>
        <div style={styles.muted}>Loading node access.</div>
      </Show>

      <Show when={result.latest}>
        <div style={styles.summary}>
          <span>{summary()}</span>
          <Show when={isFrozen(freeze())}>
            <span style={styles.badge}>commands blocked</span>
          </Show>
        </div>

        <Show
          when={result.latest.snapshot.nodes.length > 0}
          fallback={<div style={styles.empty}>No nodes are enrolled yet.</div>}
        >
          <div style={styles.list}>
            <For each={sortNodes(result.latest.snapshot.nodes)}>
              {(node, index) => (
                <div style={rowStyle(index())}>
                  <span
                    style={`${styles.dot};background:${statusColor(node)}`}
                    title={statusLabel(node)}
                  />
                  <span style={styles.body}>
                    <div style={styles.name}>{node.name}</div>
                    <div style={styles.meta}>
                      {nodeMeta(node) || statusLabel(node)}
                    </div>
                  </span>
                  <Show when={fileEnabled(result.latest.snapshot, node)}>
                    <span style={styles.tag}>files</span>
                  </Show>
                  <Show when={!isGranted(result.latest.snapshot, node)}>
                    <span style={styles.notGranted}>not granted</span>
                  </Show>
                </div>
              )}
            </For>
          </div>
        </Show>

        <div style={styles.hint}>
          Manage access, file transfer, and the global freeze in the Tethergate
          web UI or with /tethergate.
        </div>
      </Show>
    </div>
  )
}

export default Plugin.define({
  setup(ctx) {
    ctx.add(Panel, () => ({
      id: "overview",
      region: "side",
      title: "Tethergate",
      // Narrow screens (the mobile web UI) only offer a side panel through a
      // mobile view: a tab or a More-menu entry in the view switcher.
      mobile: { title: "Tethergate", order: 50, kind: "menu" },
      list: ({ session }) => [
        {
          id: "overview",
          title: "Tethergate",
          pinned: true,
          label: () => <span>Tethergate</span>,
        },
      ],
      render: (props) => (
        <TethergateOverview ctx={ctx} session={props.session} />
      ),
    }))
  },
})
