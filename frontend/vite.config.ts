/// <reference types="vitest" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Vite runs this file with Node; declaring the one Node feature we use keeps the
// type check working without adding Node's type package.
declare const process: { env: Record<string, string | undefined> };

// The dashboard and the API share one origin in the browser (http://localhost:5173):
// Vite forwards every /api request to the API container. That keeps the
// SameSite=Strict session cookie and the CSRF cookie working without CORS.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "0.0.0.0",
    port: 5173,
    strictPort: true,
    // Windows folders mounted into Docker do not send file-change events; polling sees edits.
    watch: { usePolling: process.env.VITE_POLLING === "true", interval: 500 },
    proxy: {
      "/api": { target: process.env.API_URL ?? "http://localhost:8000", changeOrigin: false },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
