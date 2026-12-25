import { defineConfig } from "vite";

// Настройки под Tauri 2 (devUrl в tauri.conf.json должен совпадать: http://localhost:1420)
export default defineConfig({
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**"] },
  },
  build: {
    target: "es2021",
    minify: "esbuild",
    sourcemap: false,
  },
});
