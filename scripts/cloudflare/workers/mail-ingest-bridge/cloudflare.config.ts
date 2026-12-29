// Cloudflare CLI project config for the mail ingest bridge Worker.
// Plain `cf/config` bindings; deploy with `cf deploy` from this
// directory (the deploy wrapper installs nothing itself: run
// `npm install` here once on a fresh checkout).
import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "mail-ingest-bridge",
    compatibilityDate: "2026-12-29",
    entrypoint: "src/index.mjs",
    workersDev: false,
    env: {
      INGEST_URL: bindings.text("https://mailingests1.rooty.id/ingest"),
      ALLOWED_DOMAIN: bindings.text("rooty.id"),
      FALLBACK_ADDRESS: bindings.text("fallback@example.com"),
      MAX_BYTES: bindings.text("20971520"),
    },
  },
});
