// Hooks for forms and Tauri events.
import { useCallback, useEffect, useRef, useState } from "react";
import type { UnlistenFn } from "@tauri-apps/api/event";
import type { Done } from "./api";
import { useApp } from "./context";

/** Sets one field of a form. */
export type FieldSetter<F> = <K extends keyof F>(key: K, value: F[K]) => void;

/** A form's state, a setter of one field and a setter of several; both setters are stable. */
export function useForm<F extends object>(init: F | (() => F)) {
  const [form, setForm] = useState<F>(init);
  const set: FieldSetter<F> = useCallback((key, value) => setForm((f) => ({ ...f, [key]: value })), []);
  const patch = useCallback((p: Partial<F>) => setForm((f) => ({ ...f, ...p })), []);
  return [form, set, patch] as const;
}

/**
 * Saving a dialog's form: `submit` runs the command and calls `onDone` if it succeeds; a
 * failure is `error`, for the dialog to show, instead of a snackbar.
 */
export function useSubmit() {
  const { run } = useApp();
  const [error, setError] = useState("");
  const submit = async <T>(busy: string, command: () => Promise<Done<T>>, onDone: (value: T) => void) => {
    setError("");
    const r = await run(busy, command, { quiet: true });
    if (r.ok) onDone(r.value);
    else if (r.error) setError(r.error);
  };
  return { error, submit };
}

/** Calls `handler` on every event `listen` subscribes to, while mounted. */
export function useTauriEvent<T>(
  listen: (handler: (payload: T) => void) => Promise<UnlistenFn>,
  handler: (payload: T) => void,
) {
  const latest = useRef(handler);
  useEffect(() => {
    latest.current = handler;
  });
  useEffect(() => {
    const unlisten = listen((payload) => latest.current(payload));
    return () => void unlisten.then((f) => f());
  }, [listen]);
}
