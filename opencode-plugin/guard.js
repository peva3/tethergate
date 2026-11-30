const ADMIN_VERBS = new Set([
  "session",
  "access",
  "node",
  "fleet",
  "auto",
  "backup",
  "restore",
])
const WRAPPERS = new Set([
  "command",
  "env",
  "exec",
  "flock",
  "ionice",
  "logsave",
  "nice",
  "nohup",
  "parallel",
  "script",
  "setsid",
  "stdbuf",
  "sudo",
  "doas",
  "taskset",
  "timeout",
  "watch",
  "xargs",
])
const WRAPPER_OPERANDS = new Map([
  ["flock", 1],
  ["timeout", 1],
])
const SHELLS = new Set(["sh", "bash", "dash", "zsh", "ksh"])

function splitSegments(command) {
  const segments = []
  let current = ""
  let quote = null
  let escaped = false
  for (let index = 0; index < command.length; index += 1) {
    const char = command[index]
    if (escaped) {
      current += char
      escaped = false
      continue
    }
    if (char === "\\" && quote !== "'") {
      current += char
      escaped = true
      continue
    }
    if (quote) {
      current += char
      if (char === quote) quote = null
      continue
    }
    if (char === "'" || char === '"') {
      quote = char
      current += char
      continue
    }
    if (command.startsWith("&&", index) || command.startsWith("||", index)) {
      segments.push(current)
      current = ""
      index += 1
      continue
    }
    if (";|\n()".includes(char)) {
      segments.push(current)
      current = ""
      continue
    }
    current += char
  }
  segments.push(current)
  return segments
}

function tokenize(segment) {
  const tokens = []
  let current = ""
  let quote = null
  let escaped = false
  for (const char of segment) {
    if (escaped) {
      current += char
      escaped = false
      continue
    }
    if (char === "\\" && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (char === quote) quote = null
      else current += char
      continue
    }
    if (char === "'" || char === '"') {
      quote = char
      continue
    }
    if (/\s/.test(char)) {
      if (current) {
        tokens.push(current)
        current = ""
      }
      continue
    }
    current += char
  }
  if (current) tokens.push(current)
  return tokens
}

function commandIndex(tokens) {
  let index = 0
  while (index < tokens.length) {
    const token = tokens[index]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      index += 1
      continue
    }
    const name = token.split("/").pop().toLowerCase()
    if (WRAPPERS.has(name)) {
      index += 1
      while (index < tokens.length && tokens[index].startsWith("-")) {
        if (["-c", "-n", "-u", "-g", "-p", "-s", "-t"].includes(tokens[index])) {
          index += 2
        } else {
          index += 1
        }
      }
      const operands = WRAPPER_OPERANDS.get(name) || 0
      for (let skipped = 0; skipped < operands && index < tokens.length; skipped += 1) {
        index += 1
      }
      continue
    }
    break
  }
  return index
}

function isAdminInvocation(tokens) {
  // Wrapper options can move the real command anywhere in the vector. Detect
  // a Tethergate executable followed by an admin verb independent of position.
  for (let i = 0; i < tokens.length; i += 1) {
    const words = tokens[i].trim().split(/\s+/)
    const name = words[0].split("/").pop().toLowerCase()
    if (name === "tethergate" || name === "tethergate.cli") {
      const rest = [...words.slice(1), ...tokens.slice(i + 1)]
      if (rest.some((token) => ADMIN_VERBS.has(token.toLowerCase()))) return true
    }
  }
  const index = commandIndex(tokens)
  if (index >= tokens.length) return false
  const command = tokens[index].split("/").pop().toLowerCase()
  const rest = tokens.slice(index + 1)
  if (SHELLS.has(command)) {
    const flag = rest.findIndex((token) => token === "-c" || /^-[a-z]*c[a-z]*$/i.test(token))
    if (flag >= 0 && rest[flag + 1] !== undefined) {
      return segmentsHaveAdmin([rest.slice(flag + 1).join(" ")])
    }
    return false
  }
  if (command === "tethergate" || command === "tethergate.cli") {
    return rest.some((token) => ADMIN_VERBS.has(token.toLowerCase()))
  }
  if (/^python[0-9.]*$/.test(command)) {
    for (let i = 0; i < rest.length; i += 1) {
      if (
        rest[i] === "-m" &&
        rest[i + 1] !== undefined &&
        rest[i + 1].startsWith("tethergate")
      ) {
        return true
      }
      if (rest[i].startsWith("-m") && rest[i].slice(2).startsWith("tethergate")) return true
    }
  }
  if (["docker", "podman", "nerdctl"].includes(command)) {
    let index = 0
    while (index < rest.length) {
      const token = rest[index]
      if (token === "--") {
        index += 1
        break
      }
      if (!token.startsWith("-")) break
      if (
        ["-H", "--host", "--context", "-c", "--config", "-l", "--log-level"].includes(
          token,
        ) &&
        index + 1 < rest.length
      ) {
        index += 2
        continue
      }
      index += 1
    }
    let sub = rest[index]
    if (sub === "container") {
      index += 1
      sub = rest[index]
    } else if (sub === "compose") {
      index += 1
      while (index < rest.length && rest[index].startsWith("-")) {
        if (
          ["-f", "--file", "-p", "--project-name", "--project-directory", "--env-file"].includes(
            rest[index],
          ) &&
          index + 1 < rest.length
        ) {
          index += 2
        } else {
          index += 1
        }
      }
      sub = rest[index]
    }
    if (sub === "exec" || sub === "run" || sub === "create") return true
  }
  // Unresolved shell expansion of the binary name is treated as admin use.
  if (command.startsWith("$") && rest.some((token) => ADMIN_VERBS.has(token.toLowerCase()))) {
    return true
  }
  return false
}

function segmentsHaveAdmin(segments) {
  for (const segment of segments) {
    const normalized = segment
      .replace(/\\\n/g, " ")
      .replace(/\$\{?IFS\}?/g, " ")
    if (isAdminInvocation(tokenize(normalized))) return true
  }
  return false
}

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
  const text = String(command || "")
  // Heredoc bodies are data for tools such as python3/cat in normal use. A
  // heredoc can still execute code through a chosen interpreter, which is the
  // documented same-user limitation; do not turn documentation into a false
  // positive.
  const heredoc = text.indexOf("<<")
  const visible = heredoc >= 0 ? text.slice(0, heredoc) : text
  if (segmentsHaveAdmin(splitSegments(visible))) {
    throw new Error(
      "Tethergate access changes must be made through the /tethergate menu or command, not a shell",
    )
  }
  // A heredoc piped into a shell executes its body. Inspect that case; keep
  // documentation heredocs aimed at cat/python as plain data.
  if (heredoc >= 0) {
    const firstLine = visible.split("\n")[0].trim()
    const firstTokens = tokenize(firstLine)
    const firstCommand = firstTokens[0]?.split("/").pop().toLowerCase()
    if (SHELLS.has(firstCommand) || firstCommand === "script" || firstCommand === "eval") {
      const body = text.slice(text.indexOf("\n", heredoc) + 1)
      if (segmentsHaveAdmin(splitSegments(body))) {
        throw new Error(
          "Tethergate access changes must be made through the /tethergate menu or command, not a shell",
        )
      }
    }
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
