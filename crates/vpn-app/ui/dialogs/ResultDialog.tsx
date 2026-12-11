import type { Shown } from "../api";
import { CodeView } from "../CodeView";
import { useApp } from "../context";
import { useT } from "../i18n";
import { Dialog, Hint, IconButton } from "../m3/components";
import type { CodeFormat } from "../highlight";

/** Read-only monospace text with a copy button; configs are syntax-colored. */
export function CopyArea({
  label,
  text,
  rows,
  format,
}: {
  label: string;
  text: string;
  rows: number;
  /** Overrides format detection (JSON / `.conf` / link / plain). */
  format?: CodeFormat;
}) {
  const { copy } = useApp();
  const t = useT();
  return (
    <div className="stack tight">
      <div className="row middle tight">
        <span className="label-large field-label grow">{label}</span>
        <IconButton icon="copy" label={t("common.copyLabel", { label })} onClick={() => copy(text)} />
      </div>
      <CodeView code={text} rows={rows} format={format} label={label} />
    </div>
  );
}

/** A share link with its QR code and configs, a subscription URL or an API key. */
export function ResultDialog({ shown, onClose }: { shown: Shown; onClose: () => void }) {
  const t = useT();
  return (
    <Dialog title={shown.title} fullScreenWhenCompact wide dismissText={t("common.close")} onDismiss={onClose}>
      {shown.hint && <Hint>{shown.hint}</Hint>}
      {shown.qr && (
        <div className="qr-frame">
          <img
            className="qr"
            src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(shown.qr)}`}
            alt={t("result.qrAlt", { label: shown.linkLabel.toLowerCase() })}
          />
        </div>
      )}
      {shown.server && <CopyArea label={t("result.server")} text={shown.server} rows={1} format="text" />}
      <CopyArea label={shown.linkLabel} text={shown.link} rows={shown.server ? 1 : 3} />
      {shown.clientConfig && <CopyArea label={t("result.clientConfig")} text={shown.clientConfig} rows={10} />}
      {shown.json && <CopyArea label={t("result.everything")} text={shown.json} rows={10} />}
    </Dialog>
  );
}
