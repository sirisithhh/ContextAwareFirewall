import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig, loadEnv } from "vite";

// Build output goes straight into the Flask app (src/web/dist), which serves it at "/".
// In dev, /api is proxied to the Flask backend (python -m src.web.app --port 8501).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const target = env.VITE_API_PROXY || "http://127.0.0.1:8501";
  return {
    plugins: [react(), tailwindcss()],
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    server: { port: 5173, proxy: { "/api": { target, changeOrigin: true } } },
    build: {
      outDir: "../src/web/dist",
      emptyOutDir: true,
      chunkSizeWarningLimit: 900,
    },
  };
});
