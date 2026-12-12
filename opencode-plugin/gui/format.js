// Formatting helpers for the Tethergate GUI panel.
//
// Deliberately free of Solid and DOM imports so the logic can be unit-tested
// with plain Node, and so the panel stays a thin renderer over RPC data.

export function sortNodes(nodes) {
  const list = Array.isArray(nodes) ? [...nodes] : []
  return list.sort((left, right) => {
    const leftOnline = Boolean(left?.online)
    const rightOnline = Boolean(right?.online)
    if (leftOnline !== rightOnline) return leftOnline ? -1 : 1
    return String(left?.name || "").localeCompare(String(right?.name || ""))
  })
}

export function grantLabel(snapshot) {
  if (!snapshot) return "no access"
  if (snapshot.grantAll || snapshot.defaultAccess === "all") return "all nodes"
  const names = Array.isArray(snapshot.grantNodes) ? snapshot.grantNodes : []
  if (names.length === 0) return "no access"
  if (names.length === 1) return names[0]
  return `${names.length} nodes`
}

export function isGranted(snapshot, node) {
  if (!snapshot || !node) return false
  if (snapshot.grantAll || snapshot.defaultAccess === "all") return true
  const names = Array.isArray(snapshot.grantNodes) ? snapshot.grantNodes : []
  return names.includes(node.name)
}

export function fileEnabled(snapshot, node) {
  if (!snapshot || !node) return false
  const names = Array.isArray(snapshot.fileNodes) ? snapshot.fileNodes : []
  return names.includes(node.name)
}

export function nodeMeta(node) {
  const version = node?.agent_version ? String(node.agent_version) : ""
  const labels =
    node?.labels && typeof node.labels === "object"
      ? Object.entries(node.labels)
          .map(([key, value]) => `${key}=${value}`)
          .join(" ")
      : ""
  return [version, labels].filter(Boolean).join(" · ")
}

export function statusLabel(node) {
  if (!node) return "unknown"
  if (node.status && node.status !== "active") return String(node.status)
  return node.online ? "online" : "offline"
}

export function statusColor(node) {
  if (!node) return "#94a3b8"
  if (node.status && node.status !== "active") return "#f59e0b"
  return node.online ? "#22c55e" : "#94a3b8"
}

export function expiryLabel(expiresAt, now = Date.now()) {
  if (typeof expiresAt !== "number" || !Number.isFinite(expiresAt)) {
    return "no expiry"
  }
  const millis = expiresAt * 1000
  if (millis <= now) return "expired"
  const date = new Date(millis)
  return `expires ${date.toISOString().slice(0, 10)}`
}

export function freezeLabel(freeze) {
  if (!freeze || !freeze.state) return "freeze unknown"
  if (freeze.state === "on") return "frozen"
  if (freeze.state === "off") return "open"
  const output = String(freeze.output || "").toLowerCase()
  if (output.includes("frozen: true") || output.includes("frozen true")) {
    return "frozen"
  }
  if (output.includes("frozen: false") || output.includes("frozen false")) {
    return "open"
  }
  return "freeze unknown"
}

export function isFrozen(label) {
  return label === "frozen"
}

export function errorMessage(error) {
  if (!error) return ""
  if (typeof error === "string") return error
  const nested =
    error.denied?.message || error.failed?.message || error.error?.message
  if (nested) return String(nested)
  if (error.message) return String(error.message)
  return "Tethergate request failed"
}
