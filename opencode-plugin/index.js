import { Plugin } from "@opencode/plugin"

import { Tethergate } from "./rpc.js"
import { TethergateService } from "./service.js"
import { makeRunner, setupTethergate } from "./setup.js"

export default Plugin.define({
  id: "tethergate",
  async setup(ctx) {
    const service = new TethergateService(makeRunner(ctx))
    return setupTethergate(ctx, service, Tethergate)
  },
})
