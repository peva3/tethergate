import { execFile } from "node:child_process"
import { promisify } from "node:util"

import { Plugin } from "@opencode/plugin"
import { Tethergate } from "./rpc.js"
import { TethergateService } from "./service.js"

const execFileAsync = promisify(execFile)
const DEFAULT_COMMAND = ["docker", "exec", "-i", "tethergate", "tethergate"]

function makeRunner(ctx) {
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

async function runCommand(service, sessionID, text) {
  const parts = String(text || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
  if (parts.length === 0) {
    return service.describe(await service.snapshot(sessionID))
  }
  const action = parts[0].toLowerCase()
  if (action === "grant" && parts[1]?.toLowerCase() === "all") {
    const data = await service.grantAll(sessionID)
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
      return "usage: /tethergate grant all | grant node1,node2 | revoke | default all --yes | default deny"
    }
    const data = await service.grantNodes(sessionID, names)
    return service.describe(data)
  }
  if (action === "revoke") {
    const current = await service.snapshot(sessionID)
    if (current.defaultAccess === "all") {
      return "default-all is active; set /tethergate default deny before revoking individual sessions"
    }
    const data = await service.revoke(sessionID)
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
    const result = await service.setDefault(mode, mode === "all")
    return `default access for new sessions: ${result.default}`
  }
  return "usage: /tethergate [grant all | grant node1,node2 | revoke | default deny | default all --yes]"
}

export default Plugin.define({
  id: "tethergate",
  async setup(ctx) {
    const service = new TethergateService(makeRunner(ctx))

    await ctx.rpc.register(Tethergate, {
      snapshot: async (input) => service.snapshot(input.sessionID),
      grantAll: async (input) => service.grantAll(input.sessionID),
      grantNodes: async (input) =>
        service.grantNodes(input.sessionID, input.nodes),
      revoke: async (input) => service.revoke(input.sessionID),
      setDefault: async (input) =>
        service.setDefault(input.mode, Boolean(input.confirm)),
    })

    // This command is available in the web UI, TUI, and any client that exposes
    // server commands. It runs in the server plugin, not through the model.
    await ctx.command.transform((editor) => {
      editor.add({
        name: "tethergate",
        description: "Manage tethergate access for the current session",
        execute: async ({ sessionID, prompt }) => {
          let message
          try {
            message = await runCommand(service, sessionID, prompt?.text)
          } catch (error) {
            message = `tethergate error: ${
              error instanceof Error ? error.message : String(error)
            }`
          }
          await ctx.session.synthetic({ sessionID, text: message })
        },
      })
    })
  },
})
