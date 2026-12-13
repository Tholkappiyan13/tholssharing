import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./worker/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "tholsvault",
    entrypoint,
    compatibilityDate: "2026-12-13",
    workersDev: true,
    env: {
      DB: bindings.d1({
        id: "4b1f369f-fa63-4597-929d-cf0e6cda2a55",
        name: "tholsvault-db",
      }),
      FILES: bindings.r2({ name: "tholsvault-files" }),
    },
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*"],
    },
  },
});
