import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Set by `tauri android dev` / `tauri ios dev`: the address the device reaches this machine at.
const host = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [react()],
  // Keep the Rust errors that `tauri dev` prints visible.
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
    host: host || false,
    hmr: host ? { protocol: "ws", host, port: 5174 } : undefined,
    watch: { ignored: ["**/src/**", "**/gen/**", "**/target/**"] },
  },
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  build: {
    // WebView2 on Windows; WebKit on Linux, macOS and iOS; Chromium on Android.
    target: ["es2021", "chrome105", "safari15"],
    minify: !process.env.TAURI_ENV_DEBUG,
    sourcemap: !!process.env.TAURI_ENV_DEBUG,
  },
});
