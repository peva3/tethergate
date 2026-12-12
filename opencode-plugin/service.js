const SESSION_RE = /^ses_[A-Za-z0-9_-]{4,128}$/
const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

export function describeSnapshot(snapshot) {
  const scope = snapshot.grantAll
    ? "all nodes"
    : snapshot.grantNodes.length
      ? snapshot.grantNodes.join(", ")
      : "no nodes"
  const files = snapshot.fileNodes?.length
    ? `; file transfer: ${snapshot.fileNodes.join(", ")}`
    : ""
  return `tethergate: this session has ${scope}${files}; default for new sessions: ${snapshot.defaultAccess}`
}

export class TethergateService {
  /**
   * @param {(args: string[]) => Promise<string>} run
   */
  constructor(run) {
    this.run = run
  }

  static validateSession(sessionID) {
    if (typeof sessionID !== "string" || !SESSION_RE.test(sessionID)) {
      throw new Error("invalid OpenCode session id (expected ses_...)")
    }
    return sessionID
  }

  static validateNode(name) {
    if (typeof name !== "string" || !NODE_RE.test(name)) {
      throw new Error(`invalid node name ${JSON.stringify(name)}`)
    }
    return name
  }

  async _json(args) {
    const output = await this.run(args)
    try {
      return JSON.parse(output)
    } catch {
      throw new Error(`tethergate returned non-JSON output for ${args.join(" ")}`)
    }
  }

  async nodeList() {
    const nodes = await this._json(["node", "list", "--json"])
    return (Array.isArray(nodes) ? nodes : []).map((node) => ({
      id: String(node.id),
      name: String(node.name),
      online: Boolean(node.online),
      status: String(node.status),
      quarantine_reason: String(node.quarantine_reason || ""),
      connected_ip: String(node.connected_ip || ""),
      labels:
        node.labels && typeof node.labels === "object" && !Array.isArray(node.labels)
          ? Object.fromEntries(
              Object.entries(node.labels).map(([key, value]) => [String(key), String(value)]),
            )
          : {},
      cert_days_left:
        typeof node.cert_days_left === "number" ? node.cert_days_left : null,
    }))
  }

  async nodeAdd(name) {
    name = TethergateService.validateNode(name)
    const data = await this._json(["node", "add", name, "--json"])
    return {
      name: String(data.name),
      command: String(data.command),
      expiresAt:
        typeof data.expires_at === "number" ? data.expires_at : null,
    }
  }

  async nodeRevoke(name) {
    name = TethergateService.validateNode(name)
    await this.run(["node", "revoke", name])
    return { node: name }
  }

  async nodeReactivate(name) {
    name = TethergateService.validateNode(name)
    await this.run(["node", "reset", name])
    return { node: name }
  }

  async nodeLabels(name, labels) {
    name = TethergateService.validateNode(name)
    if (!labels || typeof labels !== "object" || Array.isArray(labels)) {
      throw new Error("labels must be an object")
    }
    const args = ["node", "labels", name]
    for (const [key, value] of Object.entries(labels)) {
      if (!key || !String(key).trim() || String(value).includes("=")) {
        throw new Error("label keys and values must be simple")
      }
      args.push(`${String(key).trim()}=${String(value).trim()}`)
    }
    const output = await this.run(args)
    return { node: name, output: String(output || "").trim() }
  }

  async freeze(state, reason = "") {
    const args = ["freeze", state]
    if (reason) args.push("--reason", String(reason))
    const output = await this.run(args)
    return { state, output: String(output || "").trim() }
  }

  async nodeRename(name, newName) {
    name = TethergateService.validateNode(name)
    newName = TethergateService.validateNode(newName)
    await this.run(["node", "rename", name, newName])
    return { node: newName }
  }

  async nodeRetire(name) {
    name = TethergateService.validateNode(name)
    await this.run(["node", "retire", name])
    return { node: name }
  }

  async nodeUpdate(name, rollback = false) {
    name = TethergateService.validateNode(name)
    const args = ["node", "update", name]
    if (rollback) args.push("--rollback")
    const output = await this.run(args)
    return { node: name, rollback, output }
  }

  async nodeUninstall(name) {
    name = TethergateService.validateNode(name)
    const output = await this.run(["node", "uninstall", name])
    return { node: name, output }
  }

  async autoStatus() {
    const output = await this.run(["auto", "status"])
    return { output: String(output || "").trim() }
  }

  async autoPause(reason = "") {
    const output = await this.run([
      "auto",
      "pause",
      "--reason",
      String(reason || ""),
    ])
    return { output: String(output || "").trim() }
  }

  async autoResume() {
    const output = await this.run(["auto", "resume"])
    return { output: String(output || "").trim() }
  }

  async autoRun() {
    const output = await this.run(["auto", "run", "--yes"])
    return { output: String(output || "").trim() }
  }

  async fleetAdd(label = "", ttlSeconds = 3600, maxUses = 50) {
    const args = [
      "fleet",
      "add",
      "--json",
      "--label",
      String(label || ""),
      "--ttl",
      String(Math.max(60, Math.min(Number(ttlSeconds) || 3600, 86400))),
      "--max-uses",
      String(Math.max(1, Math.min(Number(maxUses) || 50, 1000))),
    ]
    const data = await this._json(args)
    return {
      id: String(data.id),
      label: String(data.label || ""),
      command: String(data.command),
      expiresAt:
        typeof data.expires_at === "number" ? data.expires_at : null,
      maxUses: Number(data.max_uses || 0),
    }
  }

  async fleetList() {
    const tokens = await this._json(["fleet", "list", "--json"])
    return (Array.isArray(tokens) ? tokens : []).map((item) => ({
      id: String(item.id),
      label: String(item.label || ""),
      uses: Number(item.uses || 0),
      maxUses: Number(item.max_uses || 0),
      valid: Boolean(item.valid),
      expiresAt:
        typeof item.expires_at === "number" ? item.expires_at : null,
    }))
  }

  async fleetRevoke(id) {
    if (typeof id !== "string" || !/^flt_[A-Za-z0-9_-]{4,64}$/.test(id)) {
      throw new Error(`invalid fleet installer id ${JSON.stringify(id)}`)
    }
    await this.run(["fleet", "revoke", id])
    return { id }
  }

  async snapshot(sessionID) {
    sessionID = TethergateService.validateSession(sessionID)
    const [nodes, access] = await Promise.all([
      this._json(["node", "list", "--json"]),
      this._json(["access", "show", "--json"]),
    ])
    const grants = Array.isArray(access.session_grants)
      ? access.session_grants
      : []
    const grant = grants.find((entry) => entry.session_id === sessionID)
    const defaultAccess = access.default === "all" ? "all" : "deny"
    const grantAll = defaultAccess === "all" || grant?.all_nodes === true
    const grantNodes = grantAll
      ? []
      : Array.isArray(grant?.node_names)
        ? grant.node_names.map(String)
        : []
    const fileNodes = Array.isArray(grant?.file_node_names)
      ? grant.file_node_names.map(String)
      : []
    return {
      sessionID,
      defaultAccess,
      grantAll,
      grantNodes,
      fileNodes,
      expiresAt:
        typeof grant?.expires_at === "number" ? grant.expires_at : null,
      nodes: (Array.isArray(nodes) ? nodes : []).map((node) => ({
        id: String(node.id),
        name: String(node.name),
        online: Boolean(node.online),
        status: String(node.status),
        quarantine_reason: String(node.quarantine_reason || ""),
        connected_ip: String(node.connected_ip || ""),
        agent_version: String(node.agent_version || ""),
        labels:
          node.labels && typeof node.labels === "object" ? node.labels : {},
        cert_days_left:
          typeof node.cert_days_left === "number" ? node.cert_days_left : null,
      })),
    }
  }

  async grantAll(sessionID) {
    sessionID = TethergateService.validateSession(sessionID)
    await this.run(["session", "grant", sessionID, "--all"])
    return this.snapshot(sessionID)
  }

  async grantNodes(sessionID, nodes) {
    sessionID = TethergateService.validateSession(sessionID)
    if (!Array.isArray(nodes) || nodes.length === 0) {
      throw new Error("choose at least one node")
    }
    const names = [...new Set(nodes.map(TethergateService.validateNode))]
    const args = ["session", "grant", sessionID]
    for (const name of names) args.push("--node", name)
    await this.run(args)
    return this.snapshot(sessionID)
  }

  async revoke(sessionID) {
    sessionID = TethergateService.validateSession(sessionID)
    await this.run(["session", "revoke", sessionID])
    return this.snapshot(sessionID)
  }

  async setDefault(mode, confirm = false) {
    if (mode !== "deny" && mode !== "all") {
      throw new Error("default access must be deny or all")
    }
    const args = ["access", "default", mode]
    if (mode === "all") {
      if (!confirm) throw new Error("allowing every session requires confirmation")
      args.push("--yes")
    }
    await this.run(args)
    const access = await this._json(["access", "show", "--json"])
    return { default: access.default === "all" ? "all" : "deny" }
  }

  describe(snapshot) {
    return describeSnapshot(snapshot)
  }
}
