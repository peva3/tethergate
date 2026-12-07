import { execFile } from "node:child_process"
import { promisify } from "node:util"

import { approvalFor } from "./approval.js"
import { withRpcErrors } from "./rpc.js"

const execFileAsync = promisify(execFile)
export const DEFAULT_COMMAND = ["docker", "exec", "-i", "tethergate", "tethergate"]

export function runnerTimeout(args) {
  const list = Array.isArray(args) ? args.map(String) : []
  const slow =
    list.includes("node") &&
    list.some((value) => ["update", "rollback", "uninstall"].includes(value))
  return slow ? 150_000 : 20_000
}

export function makeRunner(ctx) {
  const configured =
    ctx.options && Array.isArray(ctx.options.command) && ctx.options.command.length
      ? ctx.options.command
      : DEFAULT_COMMAND
  const command = configured.map(String)
  return async (args) => {
    const [binary, ...prefix] = command
    try {
      const result = await execFileAsync(binary, [...prefix, ...args], {
        timeout: runnerTimeout(args),
        maxBuffer: 2 * 1024 * 1024,
        encoding: "utf8",
      })
      return result.stdout
    } catch (error) {
      const stderr =
        error && typeof error === "object" && "stderr" in error
          ? String(error.stderr).trim()
          : ""
      throw new Error(stderr || `tethergate command failed: ${binary}`)
    }
  }
}

async function requireApproval(ctx, request) {
  await ctx.permission.assert(request)
}

const SESSION_RE = /^ses_[A-Za-z0-9_-]{4,128}$/
const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

function validSession(sessionID) {
  if (typeof sessionID !== "string" || !SESSION_RE.test(sessionID)) {
    throw new Error("invalid OpenCode session id")
  }
  return sessionID
}

function validNode(name) {
  if (typeof name !== "string" || !NODE_RE.test(name)) {
    throw new Error("invalid node name")
  }
  return name
}

export function formatError(error) {
  if (typeof error === "string") return error
  if (error instanceof Error) return error.message
  if (error && typeof error === "object") {
    if (typeof error.message === "string" && error.message) return error.message
    if (typeof error.data === "string" && error.data) return error.data
    if (
      error.data &&
      typeof error.data === "object" &&
      typeof error.data.message === "string" &&
      error.data.message
    ) {
      return error.data.message
    }
    try {
      const serialized = JSON.stringify(error)
      if (serialized && serialized !== "{}") return serialized
    } catch {
      // Fall through to the generic string form below.
    }
  }
  return String(error)
}

function nodeSummary(nodes) {
  if (!Array.isArray(nodes) || nodes.length === 0) return "No nodes enrolled."
  return nodes
    .map(
      (node) =>
        `${node.name}: ${node.online ? "online" : "offline"} (${node.status})` +
        (node.connected_ip ? ` · ${node.connected_ip}` : ""),
    )
    .join("\n")
}

export const COMMAND_HELP = `Tethergate commands:
  /tethergate                        Show this help
  /tethergate help                   Show this help
  /tethergate status                 Show this session's access and nodes
  /tethergate grant all              Grant this session every enrolled node
  /tethergate grant NODE[,NODE]      Grant this session specific nodes
  /tethergate grant KEY=VALUE        Grant active nodes matching a label
  /tethergate revoke                 Revoke this session's node access
  /tethergate default deny           New sessions get no node access
  /tethergate default all --yes      New sessions get every node
  /tethergate node list              List enrolled nodes
  /tethergate node labels NAME K=V   Set node labels for groups
  /tethergate node add NAME          Create a one-command enrollment token
  /tethergate node revoke NAME       Revoke a node
  /tethergate node reset NAME        Clear quarantine and re-enable a node
  /tethergate node rename OLD NEW    Rename a node
  /tethergate node retire NAME       Retire a node and free its name
  /tethergate node update NAME       Update a node agent to this server version
  /tethergate node rollback NAME     Roll back a node agent
  /tethergate node uninstall NAME    Remove the agent from a node
  /tethergate auto status            Show automatic agent update state
  /tethergate auto pause [REASON]    Stop future automatic agent updates
  /tethergate auto resume            Resume automatic agent updates
  /tethergate auto run               Skip the delay and start the rollout now
  /tethergate freeze on [REASON]     Stop all remote execution
  /tethergate freeze off             Reopen remote execution
  /tethergate freeze status          Show the freeze state
  /tethergate fleet add [LABEL]      Create a reusable fleet installer
  /tethergate fleet list             List fleet installers
  /tethergate fleet revoke ID        Revoke a fleet installer`

export async function runCommand(rpc, service, sessionID, text) {
  const parts = String(text || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
  if (parts.length === 0) {
    return COMMAND_HELP
  }
  const action = parts[0].toLowerCase()
  if (action === "help") {
    return COMMAND_HELP
  }
  if (action === "status") {
    const data = await rpc.snapshot({ sessionID })
    return `${service.describe(data)}\n\n${nodeSummary(data.nodes)}`
  }
  if (action === "grant" && parts[1]?.toLowerCase() === "all") {
    const data = await rpc.grantAll({ sessionID })
    return service.describe(data)
  }
  if (action === "grant") {
    const names = parts
      .slice(1)
      .join(" ")
      .split(",")
      .map((name) => name.trim())
      .filter(Boolean)
    if (names.length === 0) {
      return COMMAND_HELP
    }
    if (names.some((name) => name.includes("="))) {
      if (!names.every((name) => name.includes("="))) {
        return "grant either node names or label selectors, not both"
      }
      const labels = {}
      for (const item of names) {
        const index = item.indexOf("=")
        if (index < 1) return COMMAND_HELP
        labels[item.slice(0, index)] = item.slice(index + 1)
      }
      const listed = await rpc.nodeList({})
      const selected = listed.nodes
        .filter((node) => node.status === "active")
        .filter((node) =>
          Object.entries(labels).every(([key, value]) => node.labels?.[key] === value),
        )
        .map((node) => node.name)
      if (!selected.length) {
        return "No active nodes match that label selector."
      }
      const data = await rpc.grantNodes({ sessionID, nodes: selected })
      return service.describe(data)
    }
    const data = await rpc.grantNodes({ sessionID, nodes: names })
    return service.describe(data)
  }
  if (action === "revoke") {
    const current = await rpc.snapshot({ sessionID })
    if (current.defaultAccess === "all") {
      return "default-all is active; set /tethergate default deny before revoking individual sessions"
    }
    const data = await rpc.revoke({ sessionID })
    return service.describe(data)
  }
  if (action === "default") {
    const mode = (parts[1] || "").toLowerCase()
    if (mode !== "deny" && mode !== "all") {
      return COMMAND_HELP
    }
    if (mode === "all" && !parts.includes("--yes")) {
      return `refusing default-all without --yes; run /tethergate default all --yes\n\n${COMMAND_HELP}`
    }
    const result = await rpc.setDefault({
      mode,
      confirm: mode === "all",
      sessionID,
    })
    return `default access for new sessions: ${result.default}`
  }
  if (action === "freeze") {
    const state = (parts[1] || "status").toLowerCase()
    if (!["on", "off", "status"].includes(state)) return COMMAND_HELP
    const data = await rpc.freeze({
      sessionID,
      state,
      reason: parts.slice(2).join(" "),
    })
    return data.output || `freeze ${state}`
  }
  if (action === "auto") {
    const sub = (parts[1] || "").toLowerCase()
    if (sub === "status") {
      const data = await rpc.autoStatus({})
      return data.output || "Automatic agent updates: no status available."
    }
    if (sub === "pause") {
      const data = await rpc.autoPause({
        sessionID,
        reason: parts.slice(2).join(" "),
      })
      return data.output || "Automatic agent updates paused."
    }
    if (sub === "resume") {
      const data = await rpc.autoResume({ sessionID })
      return data.output || "Automatic agent updates resumed."
    }
    if (sub === "run") {
      const data = await rpc.autoRun({ sessionID })
      return data.output || "Automatic agent rollout started."
    }
    return COMMAND_HELP
  }
  if (action === "fleet") {
    const sub = (parts[1] || "").toLowerCase()
    if (sub === "list") {
      const data = await rpc.fleetList({})
      if (data.tokens.length === 0) return "No fleet installers."
      return data.tokens
        .map(
          (token) =>
            `${token.id}: ${token.label || "(no label)"} — ${
              token.valid ? "active" : "revoked"
            }, ${token.uses}/${token.maxUses} uses`,
        )
        .join("\n")
    }
    if (sub === "revoke") {
      const id = parts[2]
      if (!id) return COMMAND_HELP
      await rpc.fleetRevoke({ sessionID, id })
      return `Revoked fleet installer ${id}.`
    }
    if (sub !== "add") {
      return COMMAND_HELP
    }
    const data = await rpc.fleetAdd({
      sessionID,
      label: parts.slice(2).join(" "),
      ttlSeconds: 3600,
      maxUses: 50,
    })
    return data.command
  }
  if (action === "node") {
    const sub = (parts[1] || "").toLowerCase()
    if (sub === "list") {
      const data = await rpc.nodeList({})
      return nodeSummary(data.nodes)
    }
    if (sub === "labels") {
      const node = parts[2]
      const labels = {}
      for (const item of parts.slice(3)) {
        const index = item.indexOf("=")
        if (index < 1) return COMMAND_HELP
        labels[item.slice(0, index)] = item.slice(index + 1)
      }
      if (!node || !Object.keys(labels).length) return COMMAND_HELP
      const data = await rpc.nodeLabels({ node, labels, sessionID })
      return data.output || `Labels updated for ${node}.`
    }
    if (sub === "add") {
      const name = parts[2]
      if (!name) return COMMAND_HELP
      const data = await rpc.nodeAdd({ name, sessionID })
      return data.command
    }
    if (sub === "revoke") {
      const node = parts[2]
      if (!node) return COMMAND_HELP
      await rpc.nodeRevoke({ node, sessionID })
      return `Revoked node ${node}.`
    }
    if (sub === "reset") {
      const node = parts[2]
      if (!node) return COMMAND_HELP
      await rpc.nodeReactivate({ node, sessionID })
      return `Re-enabled node ${node}.`
    }
    if (sub === "rename") {
      const node = parts[2]
      const name = parts[3]
      if (!node || !name) return COMMAND_HELP
      await rpc.nodeRename({ node, name, sessionID })
      return `Renamed node ${node} to ${name}.`
    }
    if (sub === "retire") {
      const node = parts[2]
      if (!node) return COMMAND_HELP
      await rpc.nodeRetire({ node, sessionID })
      return `Retired node ${node}; its original name is free for a replacement.`
    }
    if (sub === "update" || sub === "rollback") {
      const node = parts[2]
      if (!node) return COMMAND_HELP
      const result = await rpc.nodeUpdate({
        node,
        rollback: sub === "rollback",
        sessionID,
      })
      return (
        String(result.output || "").trim() ||
        `${sub === "rollback" ? "Rolled back" : "Updated"} node ${node}.`
      )
    }
    if (sub === "uninstall") {
      const node = parts[2]
      if (!node) return COMMAND_HELP
      const result = await rpc.nodeUninstall({ node, sessionID })
      return String(result.output || "").trim() || `Uninstalled the agent on ${node}.`
    }
    return COMMAND_HELP
  }
  return `Unknown command: ${parts[0]}\n\n${COMMAND_HELP}`
}

export async function setupTethergate(ctx, service, rpcDefinition) {
  // Access changes are user decisions. Force every Tethergate authorization
  // action through OpenCode's native permission prompt, even when the user's
  // agent rules would otherwise auto-allow it. An explicit deny still wins.
  const disposers = []
  disposers.push(
    await ctx.permission.hook("evaluate", (event) => {
      if (event.action.startsWith("tethergate.") && event.effect !== "deny") {
        event.effect = "ask"
        const scoped = event.metadata && event.metadata.message
        event.message = scoped
          ? `${scoped} (Tethergate access changes require explicit approval.)`
          : "Tethergate access changes require explicit approval in OpenCode."
      }
    }),
  )


  const registration = await ctx.rpc.register(rpcDefinition, withRpcErrors({
    snapshot: async (input) => service.snapshot(validSession(input.sessionID)),
    grantAll: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "grant",
          ["scope:all"],
          "Grant this OpenCode session access to every enrolled node?",
        ),
      )
      return service.grantAll(input.sessionID)
    },
    grantNodes: async (input) => {
      validSession(input.sessionID)
      if (!Array.isArray(input.nodes) || input.nodes.length === 0) {
        throw new Error("at least one node is required")
      }
      input.nodes.forEach(validNode)
      const current = await service.snapshot(input.sessionID)
      if (current.defaultAccess === "all") {
        throw new Error("default-all is active; set default deny before choosing nodes")
      }
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "grant",
          input.nodes.map((node) => `node:${node}`),
          `Grant this OpenCode session access to ${input.nodes.join(", ")}?`,
        ),
      )
      return service.grantNodes(input.sessionID, input.nodes)
    },
    revoke: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "revoke",
          ["scope:this-session"],
          "Revoke this OpenCode session's Tethergate access?",
        ),
      )
      return service.revoke(input.sessionID)
    },
    nodeList: async () => ({ nodes: await service.nodeList() }),
    nodeLabels: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, "action:labels"],
          `Change labels on node ${input.node}?`,
        ),
      )
      return service.nodeLabels(input.node, input.labels)
    },
    freeze: async (input) => {
      validSession(input.sessionID)
      if (!["on", "off", "status"].includes(input.state)) {
        throw new Error("freeze state must be on, off, or status")
      }
      if (input.state !== "status") {
        await requireApproval(
          ctx,
          approvalFor(
            input.sessionID,
            "node",
            ["scope:all", `action:freeze-${input.state}`],
            input.state === "on"
              ? "Freeze all Tethergate remote execution?"
              : "Reopen Tethergate remote execution?",
          ),
        )
      }
      return service.freeze(input.state, input.reason)
    },
    nodeAdd: async (input) => {
      validSession(input.sessionID)
      validNode(input.name)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.name}`, "action:enroll"],
          `Create an enrollment token for node ${input.name}?`,
        ),
      )
      return service.nodeAdd(input.name)
    },
    nodeRevoke: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, "action:revoke"],
          `Revoke node ${input.node} and close its agent connection?`,
        ),
      )
      return service.nodeRevoke(input.node)
    },
    nodeReactivate: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, "action:reactivate"],
          `Re-enable quarantined node ${input.node}?`,
        ),
      )
      return service.nodeReactivate(input.node)
    },
    nodeRename: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      validNode(input.name)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, `rename:${input.name}`],
          `Rename node ${input.node} to ${input.name}?`,
        ),
      )
      return service.nodeRename(input.node, input.name)
    },
    nodeRetire: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, "action:retire"],
          `Retire node ${input.node} and free its name for a replacement?`,
        ),
      )
      return service.nodeRetire(input.node)
    },
    nodeUpdate: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [
            `node:${input.node}`,
            input.rollback ? "action:rollback" : "action:update",
          ],
          input.rollback
            ? `Roll back the agent on ${input.node} to the previous release?`
            : `Install the current agent release on ${input.node}?`,
        ),
      )
      return service.nodeUpdate(input.node, Boolean(input.rollback))
    },
    nodeUninstall: async (input) => {
      validSession(input.sessionID)
      validNode(input.node)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`node:${input.node}`, "action:uninstall"],
          `Remove the tethergate agent from ${input.node}? The server record will remain.`,
        ),
      )
      return service.nodeUninstall(input.node)
    },
    autoStatus: async () => service.autoStatus(),
    autoPause: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          ["auto-update:pause"],
          `Pause automatic agent updates${input.reason ? ` (${input.reason})` : ""}?`,
        ),
      )
      return service.autoPause(input.reason || "")
    },
    autoResume: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          ["auto-update:resume"],
          "Resume automatic agent updates?",
        ),
      )
      return service.autoResume()
    },
    autoRun: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          ["auto-update:run"],
          "Start the automatic agent rollout now, skipping the safety delay?",
        ),
      )
      return service.autoRun()
    },
    fleetList: async () => ({ tokens: await service.fleetList() }),
    fleetRevoke: async (input) => {
      validSession(input.sessionID)
      if (typeof input.id !== "string" || !/^flt_[A-Za-z0-9_-]{4,128}$/.test(input.id)) {
        throw new Error("invalid fleet installer id")
      }
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          [`fleet:${input.id}`, "action:revoke"],
          `Revoke reusable fleet installer ${input.id}?`,
        ),
      )
      return service.fleetRevoke(input.id)
    },
    fleetAdd: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "node",
          ["fleet:new", `max-uses:${input.maxUses || 50}`],
          "Create a reusable fleet installer one-liner?",
        ),
      )
      return service.fleetAdd(
        input.label || "",
        input.ttlSeconds || 3600,
        input.maxUses || 50,
      )
    },
    setDefault: async (input) => {
      validSession(input.sessionID)
      await requireApproval(
        ctx,
        approvalFor(
          input.sessionID,
          "default",
          [`default:${input.mode}`],
          input.mode === "all"
            ? "Allow every new OpenCode session to access every enrolled node?"
            : "Deny access by default for every new OpenCode session?",
        ),
      )
      return service.setDefault(input.mode, Boolean(input.confirm))
    },
  }))
  const rpc = ctx.rpc(rpcDefinition)

  // This command runs in the server plugin, not through the model. It is
  // available in the TUI, web, and desktop clients.
  disposers.push(
    await ctx.command.transform((editor) => {
    editor.add({
      name: "tethergate",
      description: "Manage tethergate access for the current session",
      execute: async ({ sessionID, prompt }) => {
        let message
        try {
          message = await runCommand(rpc, service, sessionID, prompt?.text)
        } catch (error) {
          message = `tethergate error: ${formatError(error)}`
        }
        await ctx.session.synthetic({ sessionID, text: message })
      },
      })
    }),
  )

  return async () => {
    for (const dispose of disposers.reverse()) {
      try {
        if (typeof dispose === "function") await dispose()
        else if (dispose && typeof dispose.dispose === "function") {
          await dispose.dispose()
        }
      } catch {
        // best-effort cleanup during plugin reload
      }
    }
    await registration.dispose()
  }
}
