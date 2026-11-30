// Account actions that several pages and dialogs offer.
import { api, type Done, type Shown } from "./api";
import { q, useApp } from "./context";

interface Account {
  id: string;
  name: string;
}

/** Issue a new secret of an account, after asking, and show it. */
function useIssue(
  title: string,
  text: (name: string, mine: boolean) => string,
  busy: string,
  command: (account: string) => Promise<Done<Shown>>,
) {
  const { confirmRun, show } = useApp();
  return (account: Account, mine = false) =>
    confirmRun({ title, text: text(q(account.name), mine), ok: "Issue" }, busy, () => command(account.id), {
      onDone: show,
    });
}

/** Issue a new subscription URL for an account, after asking. */
export const useNewSubscriptionUrl = () =>
  useIssue(
    "New subscription URL",
    (name) =>
      `Issue a new subscription URL for ${name}? The current one stops working, and client apps must import the new one.`,
    "Issuing a new subscription URL…",
    api.newSubscriptionUrl,
  );

/** Issue a new API key for an account, after asking; `mine` if this app logs in with it. */
export const useNewKey = () =>
  useIssue(
    "New API key",
    (name, mine) =>
      `Issue a new API key for ${name}? The current key stops working${mine ? "; this app switches to the new one" : ""}.`,
    "Issuing a new key…",
    api.newKey,
  );
