// The Android back button and back gesture. The UI keeps no history for its tabs and dialogs,
// so by default back closed the app from anywhere. While something here can take it (a dialog,
// a sub-page, a tab other than the Home page) the app listens for back and handles it;
// otherwise it doesn't listen, and the system handles back as for any app (with its animation).
import { onBackButtonPress } from "@tauri-apps/api/app";
import type { PluginListener } from "@tauri-apps/api/core";
import { useEffect, useRef } from "react";

/** What a back press closes first: a dialog before a sub-page before a tab. */
export const BackLevel = { tab: 0, subPage: 1, dialog: 2, busy: 3 } as const;

interface Entry {
  level: number;
  order: number;
  handle: () => void;
}

const entries = new Set<Entry>();
let counter = 0;

/** Running in the Android app. */
export const android = "__TAURI_INTERNALS__" in window && /Android/i.test(navigator.userAgent);

/** Handled by the highest level, and within it by the one registered last (a dialog opened over another). */
function back() {
  let top: Entry | null = null;
  for (const e of entries) {
    if (!top || e.level > top.level || (e.level === top.level && e.order > top.order)) top = e;
  }
  top?.handle();
}

let listener: PluginListener | null = null;
// Registering and unregistering are asynchronous: one at a time, each after the last.
let syncing: Promise<void> = Promise.resolve();

function sync() {
  if (!android) return;
  syncing = syncing
    .then(async () => {
      const want = entries.size > 0;
      if (want && !listener) listener = await onBackButtonPress(back);
      else if (!want && listener) {
        const l = listener;
        listener = null;
        await l.unregister();
      }
    })
    .catch((e: unknown) => console.error("back button:", e));
}

/**
 * While `enabled`, a back press calls `handler` instead of anything below `level`. A handler that
 * does nothing still takes the press: a dialog that can't be dismissed keeps what is under it.
 */
export function useBack(level: number, handler: () => void, enabled = true) {
  const latest = useRef(handler);
  latest.current = handler;
  useEffect(() => {
    if (!enabled) return;
    const entry: Entry = { level, order: counter++, handle: () => latest.current() };
    entries.add(entry);
    sync();
    return () => {
      entries.delete(entry);
      sync();
    };
  }, [level, enabled]);
}
