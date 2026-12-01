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
