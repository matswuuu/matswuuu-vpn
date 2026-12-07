// Account actions that several pages and dialogs offer.
import { api, type Done, type Shown } from "./api";
import { q, useApp } from "./context";
import { useT, type MessageKey } from "./i18n";

interface Account {
  id: string;
  name: string;
}

/** Issue a new secret of an account, after asking, and show it. */
function useIssue(
  title: MessageKey,
  text: (mine: boolean) => MessageKey,
  busy: MessageKey,
  command: (account: string) => Promise<Done<Shown>>,
) {
  const { confirmRun, show } = useApp();
  const t = useT();
  return (account: Account, mine = false) =>
    confirmRun(
      { title: t(title), text: t(text(mine), { name: q(account.name) }), ok: t("issue.ok") },
      t(busy),
      () => command(account.id),
      { onDone: show },
    );
}

/** Issue a new subscription URL for an account, after asking. */
export const useNewSubscriptionUrl = () =>
  useIssue(
    "issue.subscriptionTitle",
    () => "issue.subscriptionText",
    "issue.subscriptionBusy",
    api.newSubscriptionUrl,
  );

/** Issue a new API key for an account, after asking; `mine` if this app logs in with it. */
export const useNewKey = () =>
  useIssue("issue.keyTitle", (mine) => (mine ? "issue.keyTextMine" : "issue.keyText"), "issue.keyBusy", api.newKey);
