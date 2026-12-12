import { defineConfig } from "vite"
import { gui } from "@opencode/plugin/gui/vite"

// Builds the prebuilt CommonJS bundle that `./gui-experimental` exports.
// Solid, Effect, and the OpenCode GUI modules stay external: the app provides
// its own copy of each.
export default defineConfig({
  // The app resolves a local-directory plugin's GUI from package.json
  // exports["./gui-experimental"] -> ./dist/gui-experimental.cjs, and caches
  // that path at plugin load. /api/plugin/gui reads the cached path per
  // request, so dist/gui-experimental.cjs must exist on disk.
  plugins: [gui({ entry: "gui/index.jsx", outFile: "gui-experimental.cjs" })],
})
