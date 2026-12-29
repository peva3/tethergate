import plugin from "@opencode/plugin"
import ui from "@opencode/ui"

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

type LoadState = {
  snapshot?: any
  freeze?: any
  error?: any
  loading?: boolean
}

const cache = new Map<string, LoadState>()
const requested = new Set<string>()

function spawn(callback: () => unknown) {
  if (typeof task !== "undefined" && task && typeof task.spawn === "function") {
    task.spawn(callback)
  } else {
    void callback()
  }
}

export default plugin.defineWindow((ctx: any) => {
  const Server = ctx.GetService("Server")
  const changed = ctx.CreateSignal()

  async function load(sessionId: string, force: boolean) {
    if (!sessionId) return
    const previous = cache.get(sessionId) || {}
    cache.set(sessionId, { ...previous, loading: true, error: undefined })
    changed.Fire()
    try {
      const snapshotRes = await Server.RpcAsync("tethergate", "snapshot", { sessionID: sessionId })
      if (!snapshotRes || snapshotRes.ok === false) {
        const detail = snapshotRes && (snapshotRes.json ?? snapshotRes.error ?? snapshotRes.text)
        throw detail || "Tethergate request failed"
      }
      let freeze = null
      try {
        const freezeRes = await Server.RpcAsync("tethergate", "freeze", { sessionID: sessionId, state: "status" })
        if (freezeRes && freezeRes.ok !== false) freeze = freezeRes.json
      } catch {
        freeze = null
      }
      cache.set(sessionId, { snapshot: snapshotRes.json, freeze, loading: false })
    } catch (error) {
      if (force) {
        cache.set(sessionId, { ...previous, loading: false, error })
      } else {
        cache.set(sessionId, { ...previous, loading: false, error })
      }
    } finally {
      changed.Fire()
    }
  }

  function ensure(sessionId: string) {
    if (!sessionId || requested.has(sessionId)) return
    requested.add(sessionId)
    spawn(() => load(sessionId, false))
  }

  ctx.AddPanel({
    id: "overview",
    title: "Tethergate",
    description: "Read-only Tethergate session access overview",
    first: true,
    mobile: { title: "Tethergate", order: 50, kind: "menu" },
    onFocus: (props: any) => ensure(props.sessionId),
    render: (view: any, props: any) => {
      const sessionId = props.sessionId
      if (!sessionId) {
        return ui.col({ w: "full", pad: 16 }, [
          ui.text("No session selected.", { size: 12, color: "text-weak" }),
        ])
      }
      const state = cache.get(sessionId)
      if (!state) {
        ensure(sessionId)
        return view.Memo("tethergate-overview", `${sessionId}:loading:${changed.Version()}`, () =>
          ui.col({ w: "full", pad: 16, gap: 8, fill: "bg-base" }, [
            ui.text("Tethergate", { size: 18, weight: "semibold", color: "text-strong" }),
            ui.text("Loading Tethergate…", { size: 12, color: "text-weak" }),
          ]),
        )
      }
      return view.Memo("tethergate-overview", `${sessionId}:${changed.Version()}`, () => {
        const snapshot = state.snapshot
        const freeze = freezeLabel(state.freeze)
        const loading = !!state.loading
        const children: any[] = []

        const header: any[] = [
          ui.text("Tethergate", { size: 18, weight: "semibold", color: "text-strong" }),
          ui.spacer({ grow: 1 }),
        ]
        if (snapshot || state.freeze) {
          header.push(ui.badge({ text: freeze, variant: isFrozen(freeze) ? "warning" : "neutral" }))
        }
        header.push(
          ui.button({
            text: loading ? "Refreshing…" : "Refresh",
            size: "small",
            disabled: loading,
            onPress: view.Handler(async () => {
              await load(sessionId, true)
            }),
          }),
        )
        children.push(ui.row({ w: "full", gap: 8, align: "center" }, header))

        if (state.error) {
          children.push(ui.text(errorMessage(state.error), { size: 12, color: "status-danger", wrap: true }))
        }
        if (!snapshot && loading) {
          children.push(ui.text("Loading Tethergate…", { size: 12, color: "text-weak" }))
        }
        if (snapshot) {
          const summary = `${grantLabel(snapshot)} · ${expiryLabel(snapshot?.expiresAt ?? null)}`
          const summaryRow: any[] = [ui.text(summary, { size: 12, color: "text-weak", grow: 1, wrap: true })]
          if (isFrozen(freeze)) {
            summaryRow.push(ui.badge({ text: "commands blocked", variant: "warning" }))
          }
          children.push(ui.row({ w: "full", gap: 8, align: "center", wrap: true }, summaryRow))

          const nodes = sortNodes(snapshot.nodes || [])
          if (!nodes.length) {
            children.push(ui.text("No nodes are enrolled yet.", { size: 12, color: "text-weak" }))
          } else {
            const rows: any[] = []
            nodes.forEach((node: any, index: number) => {
              if (index > 0) rows.push(ui.divider({ w: "full", color: "border-weak" }))
              const rowChildren: any[] = [
                ui.box({
                  w: 8,
                  h: 8,
                  radius: 999,
                  fill: ui.hex(statusColor(node)),
                  label: statusLabel(node),
                }),
                ui.col({ grow: 1, gap: 2 }, [
                  ui.text(node.name, { size: 13, weight: "medium", color: "text-strong" }),
                  ui.text(nodeMeta(node) || statusLabel(node), { size: 11, color: "text-weak", wrap: true }),
                ]),
              ]
              if (fileEnabled(snapshot, node)) {
                rowChildren.push(ui.badge({ text: "FILES", variant: "accent", mono: true }))
              }
              if (!isGranted(snapshot, node)) {
                rowChildren.push(ui.text("not granted", { size: 11, color: "text-weaker" }))
              }
              rows.push(ui.row({ w: "full", gap: 8, px: 10, py: 8, align: "center" }, rowChildren))
            })
            children.push(
              ui.col({ w: "full", gap: 0, border: "border-weak", borderWidth: 1, radius: 6, clip: true }, rows),
            )
          }
        }

        children.push(
          ui.text(
            "Manage access, file transfer, and the global freeze in the Tethergate web UI or with /tethergate.",
            { size: 11, color: "text-weaker", wrap: true },
          ),
        )
        return ui.col({ w: "full", pad: 16, gap: 12, fill: "bg-base" }, children)
      })
    },
  })
})
