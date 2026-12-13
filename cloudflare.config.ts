import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "tholsvault",
    entrypoint: "./worker/index.ts",
    compatibilityDate: "2026-12-13",
    workersDev: true,
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: ["/api/*"],
    },
  },
});
