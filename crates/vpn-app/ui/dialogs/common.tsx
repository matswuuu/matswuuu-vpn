import { useEffect, useRef, useState } from "react";
import type { ProgressEvent, TrustError } from "../api";
import type { Ask } from "../context";
import { useT, type Translate } from "../i18n";
import { Dialog, Hint, Icon, LinearProgress, Spinner } from "../m3/components";

export interface Confirm extends Ask {
  action: () => void;
}

/** A step a running command reported, with its latest note. */
export interface BusyStep {
  text: string;
  note: string | null;
}

/** A running command: what it does, and the steps it reported so far. */
export interface Busy {
  title: string;
  steps: BusyStep[];
  /** How many steps it plans; 0 until it reports one. */
  total: number;
  /** `Date.now()` when it started. */
  started: number;
}

export const startBusy = (title: string): Busy => ({ title, steps: [], total: 0, started: Date.now() });

/**
 * Add a report to `busy`. A step number already seen starts that step again (a retry), which
 * drops the ones after it.
 */
export function applyProgress(busy: Busy, e: ProgressEvent): Busy {
  if (e.step < 1) return busy;
  const steps = busy.steps.slice(0, e.step);
  const i = e.step - 1;
  if (e.note) {
    if (!steps[i]) return busy;
    steps[i] = { ...steps[i], note: e.message };
  } else {
    steps[i] = { text: e.message, note: null };
  }
  // Steps it skipped (none should be) still show as done.
  for (let j = 0; j < i; j++) steps[j] ??= { text: "…", note: null };
  return { ...busy, steps, total: Math.max(e.total, steps.length) };
}

/** `m:ss`, or `h:mm:ss`. */
export function clock(ms: number): string {
  const s = Math.floor(ms / 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h}:${two(m)}:${two(s % 60)}` : `${m}:${two(s % 60)}`;
}

/** Time since `started` (ms), ticking every second while `ticking`. */
export function useElapsed(started: number, ticking = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!ticking) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [ticking]);
  return Math.max(0, now - started);
}

/** Commands shorter than this show no clock. */
const CLOCK_AFTER = 3000;

/**
 * Blocks the UI while a long operation runs. Commands that report steps show a progress bar
 * and the steps so far, each long body text (a deploy reports download URLs); the others a
 * spinner beside what they do.
 */
export function BusyDialog({ busy }: { busy: Busy }) {
  const t = useT();
  const elapsed = useElapsed(busy.started);
  const time = elapsed >= CLOCK_AFTER ? clock(elapsed) : null;
  const { title, steps, total } = busy;
  // The newest step stays in sight when the list scrolls.
  const list = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const el = list.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [steps]);

  if (steps.length === 0) {
    return (
      <div className="scrim">
        <div className="dialog busy-dialog" role="alertdialog" aria-modal="true" aria-busy="true" aria-label={title}>
          <Spinner />
          <p className="body-large busy-text" aria-live="polite">
            {title}
          </p>
          {time && <span className="label-medium busy-elapsed">{time}</span>}
        </div>
      </div>
    );
  }

  const current = steps.length;
  // Halfway through the step that runs: the bar moves at its start, and never looks finished.
  const value = (current - 0.5) / total;
  return (
    <div className="scrim">
      <div
        className="dialog busy-dialog with-steps"
        role="alertdialog"
        aria-modal="true"
        aria-busy="true"
        aria-label={title}
      >
        <h2 className="title-large busy-text">{title}</h2>
        <LinearProgress value={value} label={t("busy.step", { current, total })} />
        <div className="label-medium busy-meta">
          <span>{t("busy.step", { current, total })}</span>
          {time && <span>{time}</span>}
        </div>
        <ol ref={list} className="busy-steps" aria-live="polite">
          {steps.map((s, i) => {
            const done = i < current - 1;
            return (
              <li key={i} className={done ? "busy-step done" : "busy-step"}>
                <span className="busy-step-mark">{done ? <Icon name="check" /> : <Spinner small />}</span>
                <p className="body-medium busy-step-text">{s.text}</p>
                {s.note && !done && <p className="body-small busy-step-note">{s.note}</p>}
              </li>
            );
          })}
        </ol>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  confirm,
  onOk,
  onCancel,
}: {
  confirm: Confirm;
  onOk: () => void;
  onCancel: () => void;
}) {
  return (
    <Dialog title={confirm.title} confirmText={confirm.ok} onConfirm={onOk} onDismiss={onCancel}>
      <Hint>{confirm.text}</Hint>
    </Dialog>
  );
}

function trustText(t: Translate, e: TrustError): string {
  const params = { endpoint: e.endpoint };
  switch (e.trust) {
    case "cert":
      return t("trust.cert", params);
    case "node":
      return t("trust.node", params);
    case "ssh":
      return t("trust.ssh", params);
  }
}

export function TrustDialog({
  error,
  onTrust,
  onReject,
}: {
  error: TrustError;
  onTrust: () => void;
  onReject: () => void;
}) {
  const t = useT();
  return (
    <Dialog
      title={t(error.trust === "cert" ? "trust.titleVpnServer" : "trust.titleServer")}
      icon="key"
      confirmText={t("trust.ok")}
      onConfirm={onTrust}
      onDismiss={onReject}
    >
      <Hint>{trustText(t, error)}</Hint>
      <div className="code-box mono selectable">{error.fingerprint}</div>
    </Dialog>
  );
}
