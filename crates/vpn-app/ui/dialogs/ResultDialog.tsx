import type { Shown } from "../api";
import { useApp } from "../context";
import { Dialog, Hint, IconButton, TextArea } from "../m3/components";

/** Read-only monospace text with a copy button. */
export function CopyArea({ label, text, rows }: { label: string; text: string; rows: number }) {
  const { copy } = useApp();
  return (
    <div className="stack tight">
      <div className="row middle tight">
        <span className="label-large field-label grow">{label}</span>
        <IconButton icon="copy" label={`Copy ${label}`} onClick={() => copy(text)} />
      </div>
      <TextArea value={text} readOnly mono rows={rows} />
    </div>
  );
}

/** A share link with its QR code and configs, a subscription URL or an API key. */
export function ResultDialog({ shown, onClose }: { shown: Shown; onClose: () => void }) {
  return (
    <Dialog title={shown.title} fullScreenWhenCompact dismissText="Close" onDismiss={onClose}>
      {shown.hint && <Hint>{shown.hint}</Hint>}
      {shown.qr && (
        <div className="qr-frame">
          <img
            className="qr"
            src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(shown.qr)}`}
            alt={`QR code of the ${shown.linkLabel.toLowerCase()}`}
          />
        </div>
      )}
      <CopyArea label={shown.linkLabel} text={shown.link} rows={3} />
      {shown.clientConfig && <CopyArea label="Client config.json" text={shown.clientConfig} rows={10} />}
      {shown.json && <CopyArea label="Everything (JSON)" text={shown.json} rows={10} />}
    </Dialog>
  );
}
