const ADMIN_SHELL =
  /(?:^|[\s;&|()'"`/])(?:tethergate(?:\.cli)?\s+(?:session|access|node|fleet)\b|python[0-9.]*\s+-m\s+tethergate(?:\.cli)?\b|(?:docker|podman|nerdctl)\s+(?:compose\s+)?(?:exec|run|create)\b[\s\S]*?\btethergate\b)/i

function collectStrings(value, out, depth = 0) {
  if (depth > 8) return
  if (typeof value === "string") {
    out.push(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1)
    return
  }
  if (value && typeof value === "object") {
    for (const item of Object.values(value)) collectStrings(item, out, depth + 1)
  }
}

export function commandFromInput(input) {
  if (typeof input === "string") return input
  if (!input || typeof input !== "object") return ""
  const out = []
  collectStrings(input, out)
  return out.join("\n")
}

export function assertNoAdminShell(command) {
  if (ADMIN_SHELL.test(String(command || ""))) {
    throw new Error(
      "Tethergate access changes must be made through the /tethergate menu or command, not a shell",
    )
  }
}

export function approvalFor(sessionID, kind, resources, message) {
  if (kind !== "grant" && kind !== "revoke" && kind !== "default" && kind !== "node") {
    throw new Error(`unknown approval kind ${kind}`)
  }
  const action =
    kind === "grant"
      ? "tethergate.session.grant"
      : kind === "revoke"
        ? "tethergate.session.revoke"
        : kind === "default"
          ? "tethergate.default.set"
          : "tethergate.node.change"
  return {
    sessionID,
    action,
    resources: [String(sessionID), ...resources.map(String)],
    metadata: { plugin: "tethergate", message },
  }
}
