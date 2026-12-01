import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/roboto/wght.css";
import "./m3/m3.css";
import { App } from "./app";

async function start() {
  // In a plain browser (`npm run dev`) there is no Rust side: use a fake one.
  if (import.meta.env.DEV && !("__TAURI_INTERNALS__" in window)) (await import("./mock")).install();

  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

void start();
