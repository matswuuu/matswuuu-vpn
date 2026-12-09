// The speed test: ping, download and upload over the route in use, through the VPN when a
// connection is up.
import { useState } from "react";
import { api, type SpeedTest as Result } from "../api";
import { useApp } from "../context";
import { useT } from "../i18n";
import { Actions, Button, Card, Hint, LinearProgress, SectionTitle } from "../m3/components";

/** A rate with as many digits as matter: 185, 12.4, 3.07. */
const rate = (mbps: number) => (mbps >= 100 ? mbps.toFixed(0) : mbps >= 10 ? mbps.toFixed(1) : mbps.toFixed(2));

function Figure({ value, unit, label }: { value: string; unit: string; label: string }) {
  return (
    <div className="speed-figure">
      <span className="headline-small">
        {value}
        <span className="speed-unit label-medium"> {unit}</span>
      </span>
      <span className="label-medium">{label}</span>
    </div>
  );
}

export function SpeedTestCard() {
  const t = useT();
  const { tunnel, attempt } = useApp();
  const [result, setResult] = useState<Result | null>(null);
  const [running, setRunning] = useState(false);

  const run = async () => {
    setRunning(true);
    try {
      const r = await attempt(() => api.speedTest());
      if (r.ok) setResult(r.value);
    } finally {
      setRunning(false);
    }
  };

  return (
    <Card>
      <SectionTitle>{t("workspace.speed.title")}</SectionTitle>
      <Hint>{tunnel.state === "on" ? t("workspace.speed.throughVpn") : t("workspace.speed.direct")}</Hint>
      <div className="speed-figures">
        <Figure
          value={result?.pingMs == null ? "–" : String(result.pingMs)}
          unit="ms"
          label={t("workspace.speed.ping")}
        />
        <Figure
          value={result?.downloadMbps == null ? "–" : rate(result.downloadMbps)}
          unit="Mbps"
          label={t("workspace.speed.download")}
        />
        <Figure
          value={result?.uploadMbps == null ? "–" : rate(result.uploadMbps)}
          unit="Mbps"
          label={t("workspace.speed.upload")}
        />
      </div>
      {result?.error && <div className="form-error">{t("workspace.speed.failed", { error: result.error })}</div>}
      {running && <LinearProgress label={t("workspace.speed.running")} />}
      <Actions>
        <Button variant="tonal" icon="networkCheck" disabled={running} onClick={() => void run()}>
          {running ? t("workspace.speed.running") : t("workspace.speed.run")}
        </Button>
      </Actions>
    </Card>
  );
}
