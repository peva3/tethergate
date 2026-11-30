import { Plugin } from "@opencode/plugin/tui"
import { buildMenuOptions } from "./menu.js"
import { Tethergate } from "./rpc.js"
import { describeSnapshot } from "./service.js"
import { formatError, runCommand } from "./setup.js"

function scopeLabel(data) {
  if (data.defaultAccess === "all") return "all nodes (default)"
  if (data.grantAll) return "all nodes"
  if (data.grantNodes.length) return data.grantNodes.join(", ")
  return "no nodes"
}

export default Plugin.define({
  id: "tethergate-tui",
  async setup(ctx) {
    const rpc = ctx.client.rpc(Tethergate)
    const where = () => ({
      location: ctx.location ?? ctx.data.location.default(),
    })

    function activeSession() {
      const route = ctx.ui.router.current()
      return route.type === "session" ? route.sessionID : undefined
    }

    function toast(message, variant = "success") {
      ctx.ui.toast.show({ message, variant, duration: 4000 })
    }

    async function chooseNodes(data, sessionID) {
      if (data.nodes.length === 0) {
        toast("No nodes are enrolled", "warning")
        return []
      }
      const selected = new Set(data.grantNodes)
      for (;;) {
        const options = [
          {
            title: "Done",
            value: "__done__",
            description: selected.size
              ? `${selected.size} selected`
              : "no nodes selected",
          },
        ]
        for (const node of data.nodes) {
          options.push({
            title: node.name,
            value: node.name,
            description: `${node.online ? "online" : "offline"} · ${node.status}${
              selected.has(node.name) ? " · selected" : ""
            }`,
            category: selected.has(node.name) ? "Selected" : "Available",
            disabled: node.status !== "active" || !node.online,
          })
        }
        const value = await ctx.ui.dialog.select({
          title: "tethergate · choose nodes",
          options,
        })
        if (value === undefined) return null
        if (value === "__done__") return [...selected]
        if (selected.has(value)) selected.delete(value)
        else selected.add(value)
      }
    }

    async function enrollNode(sessionID) {
      const name = await ctx.ui.dialog.prompt({
        title: "tethergate · enroll node",
        placeholder: "node name (letters, digits, . _ -)",
      })
      if (name === undefined) return
      const data = await rpc.nodeAdd({ name, sessionID }, where())
      await ctx.ui.dialog.alert({
        title: `tethergate · ${data.name}`,
        message: `Run this on the node as root:\n\n${data.command}`,
      })
    }

    async function revokeNode(sessionID) {
      const result = await rpc.nodeList({}, where())
      const active = result.nodes.filter((node) => node.status === "active")
      if (active.length === 0) {
        toast("No active nodes to revoke", "warning")
        return
      }
      const node = await ctx.ui.dialog.select({
        title: "tethergate · revoke node",
        options: active.map((entry) => ({
          title: entry.name,
          value: entry.name,
          description: `${entry.online ? "online" : "offline"} · revoking closes its agent`,
        })),
      })
      if (!node) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: `Revoke ${node}?`,
        message:
          "The node's certificate will stop working immediately. Re-enrollment requires a new node name.",
        label: { confirm: "Revoke node", cancel: "Cancel" },
      })
      if (!confirmed) return
      await rpc.nodeRevoke({ node, sessionID }, where())
      toast(`Revoked node ${node}`)
    }

    async function selectNode(sessionID, filter, title) {
      const result = await rpc.nodeList({}, where())
      const candidates = result.nodes.filter(filter)
      if (candidates.length === 0) {
        toast("No matching nodes", "warning")
        return undefined
      }
      return ctx.ui.dialog.select({
        title,
        options: candidates.map((node) => ({
          title: node.name,
          value: node.name,
          description: `${node.online ? "online" : "offline"} · ${node.status}${
            node.cert_days_left === null
              ? ""
              : ` · cert ${node.cert_days_left}d`
          }`,
        })),
      })
    }

    async function updateNode(sessionID) {
      const node = await selectNode(
        sessionID,
        (entry) => entry.status === "active",
        "tethergate · update agent",
      )
      if (!node) return
      const action = await ctx.ui.dialog.select({
        title: `tethergate · ${node}`,
        options: [
          { title: "Install current release", value: "update" },
          { title: "Roll back to previous release", value: "rollback" },
        ],
      })
      if (!action) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: `${action === "rollback" ? "Roll back" : "Update"} ${node}?`,
        message:
          "The agent verifies the bundle checksum, swaps releases atomically, and restarts under systemd.",
        label: {
          confirm: action === "rollback" ? "Roll back" : "Update",
          cancel: "Cancel",
        },
      })
      if (!confirmed) return
      const result = await rpc.nodeUpdate(
        { node, rollback: action === "rollback", sessionID },
        where(),
      )
      toast(result.output)
    }

    async function renameNode(sessionID) {
      const node = await selectNode(
        sessionID,
        (entry) => entry.status !== "retired",
        "tethergate · rename node",
      )
      if (!node) return
      const name = await ctx.ui.dialog.prompt({
        title: `tethergate · rename ${node}`,
        placeholder: "new node name",
      })
      if (name === undefined) return
      await rpc.nodeRename({ node, name, sessionID }, where())
      toast(`Renamed ${node} to ${name}`)
    }

    async function retireNode(sessionID) {
      const node = await selectNode(
        sessionID,
        (entry) =>
          entry.status === "revoked" || entry.status === "quarantined",
        "tethergate · retire node",
      )
      if (!node) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: `Retire ${node}?`,
        message:
          "Audit history is kept. The original hostname becomes available for a fresh enrollment.",
        label: { confirm: "Retire node", cancel: "Cancel" },
      })
      if (!confirmed) return
      await rpc.nodeRetire({ node, sessionID }, where())
      toast(`Retired ${node}`)
    }

    async function uninstallNode(sessionID) {
      const node = await selectNode(
        sessionID,
        (entry) => entry.status === "active" && entry.online,
        "tethergate · uninstall agent",
      )
      if (!node) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: `Uninstall the agent on ${node}?`,
        message:
          "This removes the systemd unit and agent files. The server record remains until you revoke it.",
        label: { confirm: "Uninstall agent", cancel: "Cancel" },
      })
      if (!confirmed) return
      const result = await rpc.nodeUninstall({ node, sessionID }, where())
      toast(result.output)
    }

    async function fleetInstaller(sessionID) {
      const label = await ctx.ui.dialog.prompt({
        title: "tethergate · fleet installer",
        placeholder: "label (optional), e.g. tailnet",
      })
      if (label === undefined) return
      const data = await rpc.fleetAdd(
        {
          sessionID,
          label: label || "",
          ttlSeconds: 3600,
          maxUses: 50,
        },
        where(),
      )
      await ctx.ui.dialog.alert({
        title: "tethergate · fleet installer",
        message: `Run this on each node:\n\n${data.command}`,
      })
    }

    async function manageFleet(sessionID) {
      const result = await rpc.fleetList({}, where())
      const active = result.tokens.filter((token) => token.valid)
      if (active.length === 0) {
        toast("No active fleet installers", "warning")
        return
      }
      const id = await ctx.ui.dialog.select({
        title: "tethergate · fleet installers",
        options: active.map((token) => ({
          title: token.label || token.id,
          value: token.id,
          description: `${token.uses}/${token.maxUses} uses · expires ${
            token.expiresAt
              ? new Date(token.expiresAt * 1000).toISOString()
              : "never"
          }`,
        })),
      })
      if (!id) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: "Revoke this fleet installer?",
        message:
          "New nodes can no longer use this one-liner. Already enrolled nodes keep their certificates until revoked individually.",
        label: { confirm: "Revoke installer", cancel: "Cancel" },
      })
      if (!confirmed) return
      await rpc.fleetRevoke({ sessionID, id }, where())
      toast("Fleet installer revoked")
    }

    async function reactivateNode(sessionID) {
      const result = await rpc.nodeList({}, where())
      const quarantined = result.nodes.filter(
        (node) => node.status === "quarantined",
      )
      if (quarantined.length === 0) {
        toast("No quarantined nodes", "warning")
        return
      }
      const node = await ctx.ui.dialog.select({
        title: "tethergate · re-enable node",
        options: quarantined.map((entry) => ({
          title: entry.name,
          value: entry.name,
          description: entry.quarantine_reason || "quarantined by tripwire",
        })),
      })
      if (!node) return
      const confirmed = await ctx.ui.dialog.confirm({
        title: `Re-enable ${node}?`,
        message:
          "Only do this after reviewing the tripwire audit entry. The agent will reconnect and the session grant still applies.",
        label: { confirm: "Re-enable", cancel: "Cancel" },
      })
      if (!confirmed) return
      await rpc.nodeReactivate({ node, sessionID }, where())
      toast(`Re-enabled node ${node}`)
    }

    async function menu() {
      const sessionID = activeSession()
      if (!sessionID) {
        await ctx.ui.dialog.alert({
          title: "tethergate",
          message: "Open a session first; access is granted per session.",
        })
        return
      }
      try {
        let data = await rpc.snapshot({ sessionID }, where())
        const options = buildMenuOptions(data)
        const choice = await ctx.ui.dialog.select({
          title: `tethergate · ${scopeLabel(data)}`,
          options,
        })
        if (!choice) return

        if (choice === "all") {
          data = await rpc.grantAll({ sessionID }, where())
          toast(`Granted all nodes to this session`)
          return
        }
        if (choice === "choose") {
          const nodes = await chooseNodes(data, sessionID)
          if (!nodes || nodes.length === 0) return
          data = await rpc.grantNodes({ sessionID, nodes }, where())
          toast(`Granted ${nodes.join(", ")}`)
          return
        }
        if (choice === "revoke") {
          data = await rpc.revoke({ sessionID }, where())
          toast("Revoked this session's access")
          return
        }
        if (choice === "node-add") {
          await enrollNode(sessionID)
          return
        }
        if (choice === "fleet-add") {
          await fleetInstaller(sessionID)
          return
        }
        if (choice === "fleet-manage") {
          await manageFleet(sessionID)
          return
        }
        if (choice === "node-revoke") {
          await revokeNode(sessionID)
          return
        }
        if (choice === "node-update") {
          await updateNode(sessionID)
          return
        }
        if (choice === "node-rename") {
          await renameNode(sessionID)
          return
        }
        if (choice === "node-retire") {
          await retireNode(sessionID)
          return
        }
        if (choice === "node-uninstall") {
          await uninstallNode(sessionID)
          return
        }
        if (choice === "node-reset") {
          await reactivateNode(sessionID)
          return
        }
        if (choice === "default") {
          const next = data.defaultAccess === "all" ? "deny" : "all"
          if (next === "all") {
            const confirmed = await ctx.ui.dialog.confirm({
              title: "Allow every new session?",
              message:
                "This makes all future OpenCode sessions able to access every enrolled node without an explicit grant. Continue?",
              label: { confirm: "Allow all", cancel: "Cancel" },
            })
            if (!confirmed) return
          }
          const result = await rpc.setDefault(
            { mode: next, confirm: true, sessionID },
            where(),
          )
          toast(`Default access for new sessions: ${result.default}`)
        }
      } catch (error) {
        toast(
          `tethergate: ${
            error instanceof Error ? error.message : String(error)
          }`,
          "error",
        )
      }
    }

    ctx.keymap.layer(() => ({
      mode: "global",
      commands: [
        {
          id: "tethergate.panel",
          title: "tethergate access",
          description: "Grant this OpenCode session access to remote nodes",
          group: "tethergate",
          palette: true,
          slash: { name: "tethergate", arguments: true },
          run: async (input) => {
            const text = typeof input === "string" ? input.trim() : ""
            if (!text) return menu()
            const sessionID = activeSession()
            if (!sessionID) {
              toast("Open a session before running tethergate commands", "warning")
              return
            }
            try {
              const message = await runCommand(
                rpc,
                { describe: describeSnapshot },
                sessionID,
                text,
              )
              await ctx.ui.dialog.alert({ title: "tethergate", message })
            } catch (error) {
              await ctx.ui.dialog.alert({
                title: "tethergate error",
                message: formatError(error),
              })
            }
          },
        },
      ],
    }))
  },
})
