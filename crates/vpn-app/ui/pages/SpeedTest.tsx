// The speed test: ping, download and upload over the route in use, through the VPN when a
// connection is up, with the numbers updating as they are measured. A destination of its own;
// the page stays mounted while hidden, so a test keeps running while another page is open, and
// its result stays until the next one.
import { useState } from "react";
import { api, onSpeedTest, type SpeedReading, type SpeedTest as Result } from "../api";
import { useApp } from "../context";
import { useT } from "../i18n";
import { Button, FormError, Hint, Icon, LinearProgress, Page } from "../m3/components";
import type { IconName } from "../m3/icons";

/** A rate with as many digits as matter: 185, 12.4, 3.07. */
const rate = (mbps: number) =>
  mbps >= 100 ? mbps.toFixed(0) : mbps >= 10 ? mbps.toFixed(1) : mbps.toFixed(2);

type Metric = SpeedReading["phase"];

/** The speed test's state. */
interface SpeedTestState {
  /** The final numbers once a test is done. */
  result: Result | null;
  /** The live numbers while one runs. */
  live: SpeedReading | null;
  running: boolean;
  run(): Promise<void>;
}

function useSpeedTest(): SpeedTestState {
  const { attempt } = useApp();
  const [result, setResult] = useState<Result | null>(null);
  const [live, setLive] = useState<SpeedReading | null>(null);
  const [running, setRunning] = useState(false);
  const run = async () => {
    setRunning(true);
    setResult(null);
    setLive({ phase: "ping", pingMs: null, downloadMbps: null, uploadMbps: null, bytes: 0 });
    let unlisten: (() => void) | null = null;
    try {
      unlisten = await onSpeedTest(setLive);
      const r = await attempt(() => api.speedTest());
      if (r.ok) setResult(r.value);
    } finally {
      unlisten?.();
      setRunning(false);
    }
  };
  return { result, live, running, run };
}

/** The numbers to show: the final ones once done, the live ones while it runs. */
function figures(state: SpeedTestState) {
  const { result, live, running } = state;
  return {
    ping: result ? result.pingMs : (live?.pingMs ?? null),
    download: result ? result.downloadMbps : (live?.downloadMbps ?? null),
    upload: result ? result.uploadMbps : (live?.uploadMbps ?? null),
    phase: running ? (live?.phase ?? null) : null,
  };
}

const METRIC_ICON: Record<Metric, IconName> = { ping: "networkCheck", download: "arrowDownward", upload: "arrowUpward" };

function Figure({
  metric,
  value,
  unit,
  active,
}: {
  metric: Metric;
  value: string | number | null;
  unit: string;
  active: boolean;
}) {
  const t = useT();
  const label = t(`speedtest.${metric}`);
  return (
    <div className={active ? "speed-figure active" : "speed-figure"} aria-current={active ? "step" : undefined}>
      <span className="speed-label label-large">
        <Icon name={METRIC_ICON[metric]} small />
        {label}
      </span>
      <span className="speed-value headline-medium tabular">{value ?? "—"}</span>
      <span className="speed-unit body-small">{unit}</span>
      {active && <LinearProgress label={label} />}
    </div>
  );
}

/** The test's page: the route it measures, the main number, the three figures, and Start. */
export function SpeedTestPage({ hidden }: { hidden: boolean }) {
  const t = useT();
  const state = useSpeedTest();
  const { tunnel } = useApp();
  const f = figures(state);
  const ms = t("speedtest.ms");
  const mbps = t("speedtest.mbps");
  const { result, running } = state;
  const started = running || result !== null;
  // The big number: what is measured now, else the download once done.
  const focus: Metric = f.phase ?? "download";
  const focusValue = focus === "ping" ? f.ping : focus === "download" ? f.download : f.upload;
  const focusText = focusValue == null ? "—" : focus === "ping" ? String(focusValue) : rate(focusValue);
  const vpn = tunnel.state === "on";

  return (
    <Page title={t("speedtest.title")} hidden={hidden}>
      <div className="speed">
        <section className="speed-hero" aria-label={t("speedtest.title")}>
          <span className="speed-route label-large" data-vpn={vpn}>
            <Icon name={vpn ? "vpnLock" : "language"} small />
            {vpn ? t("speedtest.viaVpn", { label: tunnel.label }) : t("speedtest.viaDirect")}
          </span>
          {started ? (
            <div className="speed-readout" aria-live="polite" aria-busy={running}>
              <span className="speed-readout-label title-small">
                <Icon name={METRIC_ICON[focus]} small />
                {t(`speedtest.${focus}`)}
              </span>
              <span className="speed-readout-value tabular">
                <span className="display-large">{focusText}</span>
                <span className="title-medium">{focus === "ping" ? ms : mbps}</span>
              </span>
            </div>
          ) : (
            <div className="speed-idle">
              <span className="empty-state-icon">
                <Icon name="speed" />
              </span>
              <Hint className="center">{vpn ? t("speedtest.throughVpn") : t("speedtest.direct")}</Hint>
            </div>
          )}
          <Button variant="filled" icon="networkCheck" disabled={running} onClick={() => void state.run()}>
            {running ? t("speedtest.running") : result ? t("speedtest.again") : t("speedtest.run")}
          </Button>
        </section>
        <div className="speed-figures" role="group" aria-label={t("speedtest.results")}>
          <Figure metric="ping" value={f.ping} unit={ms} active={f.phase === "ping"} />
          <Figure
            metric="download"
            value={f.download == null ? null : rate(f.download)}
            unit={mbps}
            active={f.phase === "download"}
          />
          <Figure
            metric="upload"
            value={f.upload == null ? null : rate(f.upload)}
            unit={mbps}
            active={f.phase === "upload"}
          />
        </div>
        {result?.error && <FormError>{t("speedtest.failed", { error: result.error })}</FormError>}
      </div>
    </Page>
  );
}
