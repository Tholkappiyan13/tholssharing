/// <reference types="vite/client" />

// Vite transforms imports with ?url into emitted asset URLs.
declare module "pdfjs-dist/build/pdf.worker.min.mjs?url" {
  const workerUrl: string;
  export default workerUrl;
}
