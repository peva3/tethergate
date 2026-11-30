import { execFile } from "node:child_process"
import { promisify } from "node:util"

import {
  approvalFor,
  assertNoAdminShell,
  commandFromInput,
} from "./guard.js"

const execFileAsync = promisify(execFile)
export const DEFAULT_COMMAND = ["docker", "exec", "-i", "tethergate", "tethergate"]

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
        timeout: 20_000,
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

function nodeSummary(nodes) {
  if (!Array.isArray(nodes) || nodes.length === 0) return "No nodes enrolled."
  return nodes
    .map(
      (node) =>
        `${node.name}: ${node.online ? "online" : "offline"} (${node.status})`,
    )
    .join("\n")
}

export async function runCommand(rpc, service, sessionID, text) {
  const parts = String(text || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
  if (parts.length === 0) {
    return service.describe(await rpc.snapshot({ sessionID }))
  }
  const action = parts[0].toLowerCase()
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
      return "usage: /tethergate grant all | grant node1,node2 | revoke | default all --yes | default deny | node add NAME"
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
      return "usage: /tethergate default deny | default all --yes"
    }
    if (mode === "all" && !parts.includes("--yes")) {
      return "refusing default-all without --yes; run /tethergate default all --yes"
    }
    const result = await rpc.setDefault({
      mode,
      confirm: mode === "all",
      sessionID,
    })
    return `default access for new sessions: ${result.default}`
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
      if (!id) return "usage: /tethergate fleet revoke ID"
      await rpc.fleetRevoke({ sessionID, id })
      return `Revoked fleet installer ${id}.`
    }
    if (sub !== "add") {
      return "usage: /tethergate fleet add [label] | fleet list | fleet revoke ID"
    }
    const data = await rpc.fleetAdd({
      sessionID,
      label: parts.slice(2).join(" "),
      ttlSeconds: 3600,
      maxUses: 50,
    })
    return `Fleet installer ${data.id}.\n\nRun on each node:\n\n${data.command}`
  }
  if (action === "node") {
    const sub = (parts[1] || "").toLowerCase()
    if (sub === "list") {
      const data = await rpc.nodeList({})
      return nodeSummary(data.nodes)
    }
    if (sub === "add") {
      const name = parts[2]
      if (!name) return "usage: /tethergate node add NAME"
      const data = await rpc.nodeAdd({ name, sessionID })
      return `Enrollment token created for ${data.name}.\n\nRun on the node:\n\n${data.command}`
    }
    if (sub === "revoke") {
      const node = parts[2]
      if (!node) return "usage: /tethergate node revoke NAME"
      await rpc.nodeRevoke({ node, sessionID })
      return `Revoked node ${node}.`
    }
    if (sub === "reset") {
      const node = parts[2]
      if (!node) return "usage: /tethergate node reset NAME"
      await rpc.nodeReactivate({ node, sessionID })
      return `Re-enabled node ${node}.`
    }
    return "usage: /tethergate node list | node add NAME | node revoke NAME | node reset NAME"
  }
  return "usage: /tethergate [grant all | grant node1,node2 | revoke | default deny | default all --yes | node add NAME | node list | node revoke NAME]"
}

export async function setupTethergate(ctx, service, rpcDefinition) {
  // Access changes are user decisions. Force every Tethergate authorization
  // action through OpenCode's native permission prompt, even when the user's
  // agent rules would otherwise auto-allow it. An explicit deny still wins.
  await ctx.permission.hook("evaluate", (event) => {
    if (event.action.startsWith("tethergate.") && event.effect !== "deny") {
      event.effect = "ask"
      event.message =
        "Tethergate access changes require explicit approval in OpenCode."
    }
  })

  // A model with a shell tool must not be able to bypass the UI by running
  // the admin CLI or `docker exec` itself.
  await ctx.tool.hook("execute.before", (event) => {
    // File-edit tools are data, not process launches. Inspect every other
    // tool so custom/renamed shell tools cannot bypass the guard.
    if (/^(edit|write|read|patch|apply_patch|multiedit|compress|todowrite|todoread|question|search)$/i.test(String(event.tool || ""))) {
      return
    }
    assertNoAdminShell(commandFromInput(event.input))
  })
  await ctx.shell.hook("create.before", (event) => {
    assertNoAdminShell(event.command)
  })

  const registration = await ctx.rpc.register(rpcDefinition, {
    snapshot: async (input) => service.snapshot(input.sessionID),
    grantAll: async (input) => {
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
    nodeAdd: async (input) => {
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
    fleetList: async () => ({ tokens: await service.fleetList() }),
    fleetRevoke: async (input) => {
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
  })
  const rpc = ctx.rpc(rpcDefinition)

  // This command runs in the server plugin, not through the model. It is
  // available in the TUI, web, and desktop clients.
  await ctx.command.transform((editor) => {
    editor.add({
      name: "tethergate",
      description: "Manage tethergate access for the current session",
      execute: async ({ sessionID, prompt }) => {
        let message
        try {
          message = await runCommand(rpc, service, sessionID, prompt?.text)
        } catch (error) {
          message = `tethergate error: ${
            error instanceof Error ? error.message : String(error)
          }`
        }
        await ctx.session.synthetic({ sessionID, text: message })
      },
    })
  })

  return async () => {
    await registration.dispose()
  }
}
