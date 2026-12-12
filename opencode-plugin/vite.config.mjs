import { defineConfig } from "vite"
import { gui } from "@opencode/plugin/gui/vite"

// Builds the prebuilt CommonJS bundle that `./gui-experimental` exports.
// Solid, Effect, and the OpenCode GUI modules stay external: the app provides
// its own copy of each.
export default defineConfig({
  plugins: [gui({ entry: "gui/index.jsx" })],
})
