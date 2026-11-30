import { defineConfig, loadEnv, type Plugin, type ProxyOptions } from "vite";
import type { IncomingMessage, ServerResponse } from "node:http";
import fs from "node:fs";
import { createRequire } from "node:module";

/** Redoc's standalone bundle, from node_modules at the pinned version: served in dev, emitted in the build. No CDN. */
const redocFile = createRequire(import.meta.url).resolve("redoc/bundles/redoc.standalone.js");
function redocVendor(): Plugin {
  return {
    name: "mithridate-redoc-vendor",
    configureServer(server) {
      server.middlewares.use((req: IncomingMessage, res: ServerResponse, next: () => void) => {
        if (req.url !== "/vendor/redoc.standalone.js") return next();
        res.setHeader("content-type", "text/javascript; charset=utf-8");
        res.end(fs.readFileSync(redocFile));
      });
    },
    generateBundle() {
      this.emitFile({ type: "asset", fileName: "vendor/redoc.standalone.js", source: fs.readFileSync(redocFile) });
    },
  };
}

/**
 * The console is served by the service itself in production and in the demo (same origin: cookies, CSRF and WebAuthn need one).
 * This config only builds, and, for `vite` (dev), forwards /v1 to the service as a plain proxy: no key is added, no person is
 * named, the browser's own cookie and headers pass through. Open the dev server at http://localhost:<port> and start the service
 * with MITHRIDATE_F_IDENTITY_EXTRA_ORIGINS=http://localhost:<port> so passkeys and CSRF accept that origin.
 */
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "MITHRIDATE_");
  const api = env.MITHRIDATE_CONSOLE_API ?? process.env.MITHRIDATE_CONSOLE_API ?? "http://127.0.0.1:8787";
  const proxy: Record<string, ProxyOptions> = { "/v1": { target: api, changeOrigin: false, xfwd: true } };
  return {
    // fs.allow: the dev server also serves the transparency verifier files that pages/transparency links into ../transparency.
    server: { host: "127.0.0.1", strictPort: true, proxy, fs: { allow: [".."] } },
    preview: { host: "127.0.0.1", strictPort: true, proxy },
    plugins: [redocVendor()],
    build: { target: "es2022", rollupOptions: { input: { main: "index.html", docs: "docs.html" } } },
  };
});
