// The main screen: the IP address the internet sees first, then this device's VPN connection (its
// state, the button, and what it connects through), then the server under it: the vpn-server logged in to, the details of
// where this device connects, its version and updates, and logging out. Under Home: the pages
// that log in to a server, set one up, move it, or update it over SSH.
import { useEffect } from "react";
import { BackLevel, useBack } from "../back";
import { useApp, type HomeSubPage } from "../context";
import { useT } from "../i18n";
import { Page } from "../m3/components";
import { useIpCheck } from "../ip";
import { ConnectionHero, useConnectionChoice, useServerDetails } from "./Connection";
import { IpCard } from "./IpInfo";
import { CreateServer, LoginForm, MoveServer, ServerCard, subPageAllowed, UpdateOverSsh } from "./ServerPages";

export function HomePage({
  hidden,
  sub,
  onSub,
}: {
  hidden: boolean;
  /** The sub-page open under Home, if any. */
  sub: HomeSubPage | null;
  onSub: (sub: HomeSubPage | null) => void;
}) {
  const t = useT();
  const { view, busy } = useApp();
  const choice = useConnectionChoice();
  const details = useServerDetails(choice);
  // Checked while Home is hidden too: it stays mounted, so the address is fresh on return.
  const ip = useIpCheck();
  const back = () => onSub(null);
  // Going back does nothing while a login, setup or move runs (the busy overlay is up).
  useBack(BackLevel.subPage, back, sub !== null && !hidden);

  // Logging in or setting up a server leaves its page; so do logging out or a move elsewhere.
  const open = sub !== null && subPageAllowed(sub, view) ? sub : null;
  useEffect(() => {
    if (sub !== null && open === null) onSub(null);
  }, [sub, open, onSub]);

  /** A server sub-page: kept mounted, so going back keeps what was typed. */
  const shows = (page: HomeSubPage) => !hidden && open === page;
  return (
    <>
      <Page title={t("home.title")} hidden={hidden || open !== null}>
        <div className="home">
          {/* On a phone these fill the screen; the server is below the fold. */}
          <div className="home-fold">
            <IpCard ip={ip} />
            <ConnectionHero choice={choice} onSub={onSub} />
          </div>
          <ServerCard details={details} onSub={onSub} />
        </div>
      </Page>
      <Page title={t("workspace.logInToServer")} hidden={!shows("login")} onBack={back} backDisabled={busy}>
        <LoginForm />
      </Page>
      <Page title={t("workspace.createNew")} hidden={!shows("create")} onBack={back} backDisabled={busy}>
        <CreateServer active={shows("create")} />
      </Page>
      <Page title={t("workspace.moveToAnother")} hidden={!shows("move")} onBack={back} backDisabled={busy}>
        <MoveServer active={shows("move")} onMoved={back} />
      </Page>
      <Page title={t("workspace.updateServer")} hidden={!shows("update")} onBack={back} backDisabled={busy}>
        <UpdateOverSsh active={shows("update")} onDone={back} />
      </Page>
    </>
  );
}
