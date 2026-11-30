const ADMIN_SHELL = /(?:^|[\s;&|()])(?:tethergate\s+(?:session|access|node|fleet)\b|(?:docker|podman)\s+(?:compose\s+)?(?:exec|run)\b[^\n]*\btethergate\b)/i

export function commandFromInput(input) {
  if (typeof input === "string") return input
  if (!input || typeof input !== "object") return ""
  for (const key of ["command", "cmd", "script", "input"]) {
    if (typeof input[key] === "string") return input[key]
  }
  try {
    return JSON.stringify(input)
  } catch {
    return ""
  }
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
