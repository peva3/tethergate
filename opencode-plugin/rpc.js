import { Rpc } from "@opencode/plugin/rpc"

const nodeSchema = {
  type: "object",
  properties: {
    id: { type: "string" },
    name: { type: "string" },
    online: { type: "boolean" },
    status: { type: "string" },
    quarantine_reason: { type: "string" },
    connected_ip: { type: "string" },
    labels: {
      type: "object",
      additionalProperties: { type: "string" },
    },
    agent_version: { type: "string" },
    cert_days_left: { type: ["integer", "null"] },
  },
  required: ["id", "name", "online", "status"],
  additionalProperties: false,
}

const snapshotSchema = {
  type: "object",
  properties: {
    sessionID: { type: "string" },
    defaultAccess: { type: "string", enum: ["deny", "all"] },
    grantAll: { type: "boolean" },
    grantNodes: { type: "array", items: { type: "string" } },
    fileNodes: { type: "array", items: { type: "string" } },
    expiresAt: { type: ["integer", "null"] },
    nodes: { type: "array", items: nodeSchema },
  },
  required: [
    "sessionID",
    "defaultAccess",
    "grantAll",
    "grantNodes",
    "fileNodes",
    "expiresAt",
    "nodes",
  ],
  additionalProperties: false,
}

const sessionInput = {
  type: "object",
  properties: { sessionID: { type: "string" } },
  required: ["sessionID"],
  additionalProperties: false,
}

const rpcFailure = {
  type: "object",
  properties: { message: { type: "string" } },
  required: ["message"],
  additionalProperties: false,
}

const rpcErrors = { failed: rpcFailure, denied: rpcFailure }

const nodeChangeInput = {
  type: "object",
  properties: {
    sessionID: { type: "string" },
    node: { type: "string" },
  },
  required: ["sessionID", "node"],
  additionalProperties: false,
}

const methods = {
    snapshot: {
      input: sessionInput,
      output: snapshotSchema,
    },
    grantAll: {
      input: sessionInput,
      output: snapshotSchema,
    },
    grantNodes: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          nodes: {
            type: "array",
            minItems: 1,
            items: { type: "string" },
          },
        },
        required: ["sessionID", "nodes"],
        additionalProperties: false,
      },
      output: snapshotSchema,
    },
    revoke: {
      input: sessionInput,
      output: snapshotSchema,
    },
    nodeList: {
      input: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          nodes: { type: "array", items: nodeSchema },
        },
        required: ["nodes"],
        additionalProperties: false,
      },
    },
    nodeLabels: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          node: { type: "string" },
          labels: {
            type: "object",
            additionalProperties: { type: "string" },
          },
        },
        required: ["sessionID", "node", "labels"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          node: { type: "string" },
          output: { type: "string" },
        },
        required: ["node", "output"],
        additionalProperties: false,
      },
    },
    freeze: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          state: { type: "string", enum: ["on", "off", "status"] },
          reason: { type: "string" },
        },
        required: ["sessionID", "state"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          state: { type: "string" },
          output: { type: "string" },
        },
        required: ["state", "output"],
        additionalProperties: false,
      },
    },
    nodeAdd: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          name: { type: "string" },
        },
        required: ["sessionID", "name"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          name: { type: "string" },
          command: { type: "string" },
          expiresAt: { type: ["integer", "null"] },
        },
        required: ["name", "command", "expiresAt"],
        additionalProperties: false,
      },
    },
    nodeRevoke: {
      input: nodeChangeInput,
      output: {
        type: "object",
        properties: { node: { type: "string" } },
        required: ["node"],
        additionalProperties: false,
      },
    },
    nodeReactivate: {
      input: nodeChangeInput,
      output: {
        type: "object",
        properties: { node: { type: "string" } },
        required: ["node"],
        additionalProperties: false,
      },
    },
    nodeRename: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          node: { type: "string" },
          name: { type: "string" },
        },
        required: ["sessionID", "node", "name"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { node: { type: "string" } },
        required: ["node"],
        additionalProperties: false,
      },
    },
    nodeRetire: {
      input: nodeChangeInput,
      output: {
        type: "object",
        properties: { node: { type: "string" } },
        required: ["node"],
        additionalProperties: false,
      },
    },
    nodeUpdate: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          node: { type: "string" },
          rollback: { type: "boolean" },
        },
        required: ["sessionID", "node", "rollback"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          node: { type: "string" },
          rollback: { type: "boolean" },
          output: { type: "string" },
        },
        required: ["node", "rollback", "output"],
        additionalProperties: false,
      },
    },
    nodeUninstall: {
      input: nodeChangeInput,
      output: {
        type: "object",
        properties: {
          node: { type: "string" },
          output: { type: "string" },
        },
        required: ["node", "output"],
        additionalProperties: false,
      },
    },
    fleetList: {
      input: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          tokens: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string" },
                label: { type: "string" },
                uses: { type: "integer" },
                maxUses: { type: "integer" },
                valid: { type: "boolean" },
                expiresAt: { type: ["integer", "null"] },
              },
              required: ["id", "label", "uses", "maxUses", "valid", "expiresAt"],
              additionalProperties: false,
            },
          },
        },
        required: ["tokens"],
        additionalProperties: false,
      },
    },
    fleetRevoke: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          id: { type: "string" },
        },
        required: ["sessionID", "id"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
        additionalProperties: false,
      },
    },
    fleetAdd: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          label: { type: "string" },
          ttlSeconds: { type: "integer", minimum: 60, maximum: 86400 },
          maxUses: { type: "integer", minimum: 1, maximum: 1000 },
        },
        required: ["sessionID"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: {
          id: { type: "string" },
          label: { type: "string" },
          command: { type: "string" },
          expiresAt: { type: ["integer", "null"] },
          maxUses: { type: "integer" },
        },
        required: ["id", "label", "command", "expiresAt", "maxUses"],
        additionalProperties: false,
      },
    },
    autoStatus: {
      input: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { output: { type: "string" } },
        required: ["output"],
        additionalProperties: false,
      },
    },
    autoPause: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          reason: { type: "string" },
        },
        required: ["sessionID"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { output: { type: "string" } },
        required: ["output"],
        additionalProperties: false,
      },
    },
    autoResume: {
      input: {
        type: "object",
        properties: { sessionID: { type: "string" } },
        required: ["sessionID"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { output: { type: "string" } },
        required: ["output"],
        additionalProperties: false,
      },
    },
    autoRun: {
      input: {
        type: "object",
        properties: { sessionID: { type: "string" } },
        required: ["sessionID"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { output: { type: "string" } },
        required: ["output"],
        additionalProperties: false,
      },
    },
    setDefault: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string" },
          mode: { type: "string", enum: ["deny", "all"] },
          confirm: { type: "boolean" },
        },
        required: ["sessionID", "mode", "confirm"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { default: { type: "string", enum: ["deny", "all"] } },
        required: ["default"],
        additionalProperties: false,
      },
    },
}

for (const method of Object.values(methods)) {
  method.errors = rpcErrors
}

export function formatRpcError(error) {
  if (error && typeof error === "object") {
    const tag = String(error._tag || error.name || "")
    if (tag.includes("Declined") || tag.includes("Blocked")) {
      return "permission declined; no changes were made"
    }
    if (typeof error.message === "string" && error.message) return error.message
    if (error.data && typeof error.data.message === "string") return error.data.message
  }
  return String(error || "operation failed")
}

export function withRpcErrors(handlers) {
  return Object.fromEntries(
    Object.entries(handlers).map(([name, handler]) => [
      name,
      async (input, context) => {
        try {
          return await handler(input)
        } catch (error) {
          const message = formatRpcError(error)
          const type = message.startsWith("permission declined") ? "denied" : "failed"
          if (context && typeof context.error === "function") {
            return context.error(type, message, { message })
          }
          throw error
        }
      },
    ]),
  )
}

export const Tethergate = Rpc.define({
  id: "tethergate",
  methods,
  events: {},
})
