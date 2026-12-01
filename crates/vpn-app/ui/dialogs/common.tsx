import type { TrustError } from "../api";
import type { Ask } from "../context";
import { Dialog, Hint, Spinner } from "../m3/components";

export interface Confirm extends Ask {
  action: () => void;
}

/**
 * Blocks the UI while a long operation runs. The text is a step that can be long (a deploy
 * reports download URLs), so it is body text beside the spinner, not a headline.
 */
export function BusyDialog({ text }: { text: string }) {
  return (
    <div className="scrim">
      <div className="dialog busy-dialog" role="alertdialog" aria-modal="true" aria-busy="true" aria-label={text}>
        <Spinner />
        <p className="body-large busy-text" aria-live="polite">
          {text}
        </p>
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

function trustText(e: TrustError): string {
  switch (e.trust) {
    case "cert":
      return `First connection to ${e.endpoint}, which has a self-signed certificate. Check that its fingerprint matches before trusting it (on the server: vpn-server fingerprint).`;
    case "node":
      return `The vpn-server connects to the node ${e.endpoint} for the first time. Check that the node's host key fingerprint matches before trusting it (on the node: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).`;
    case "ssh":
      return `First connection to ${e.endpoint}, to set up vpn-server there. Check that the machine's host key fingerprint matches before trusting it (on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).`;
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
  return (
    <Dialog
      title={error.trust === "cert" ? "Trust this vpn-server?" : "Trust this server?"}
      icon="key"
      confirmText="Trust and continue"
      onConfirm={onTrust}
      onDismiss={onReject}
    >
      <Hint>{trustText(error)}</Hint>
      <div className="code-box mono selectable">{error.fingerprint}</div>
    </Dialog>
  );
}
