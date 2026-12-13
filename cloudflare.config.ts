import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./worker/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "tholssharing",
    entrypoint,
    compatibilityDate: "2026-12-13",
    workersDev: true,
    env: {
      BETTER_AUTH_URL: bindings.text(
        "https://tholssharing.tholkappiyan132005.workers.dev",
      ),
      DB: bindings.d1({
        id: "4b1f369f-fa63-4597-929d-cf0e6cda2a55",
      }),
      FILES: bindings.r2({ name: "tholsvault-files" }),
    },
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*"],
    },
  },
});
