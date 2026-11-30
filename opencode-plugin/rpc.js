import { Rpc } from "@opencode/plugin/rpc"

const nodeSchema = {
  type: "object",
  properties: {
    id: { type: "string" },
    name: { type: "string" },
    online: { type: "boolean" },
    status: { type: "string" },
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
    expiresAt: { type: ["integer", "null"] },
    nodes: { type: "array", items: nodeSchema },
  },
  required: [
    "sessionID",
    "defaultAccess",
    "grantAll",
    "grantNodes",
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

export const Tethergate = Rpc.define({
  id: "tethergate",
  methods: {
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
    setDefault: {
      input: {
        type: "object",
        properties: {
          mode: { type: "string", enum: ["deny", "all"] },
          confirm: { type: "boolean" },
        },
        required: ["mode", "confirm"],
        additionalProperties: false,
      },
      output: {
        type: "object",
        properties: { default: { type: "string", enum: ["deny", "all"] } },
        required: ["default"],
        additionalProperties: false,
      },
    },
  },
  events: {},
})
