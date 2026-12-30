// The main screen: the IP address the internet sees first, then this device's VPN connection (its
// state and the button), then what it connects through and the server under it: the vpn-server
// logged in to, the details of where this device connects (with the route there, on a globe of
// its own), its version and updates, and logging out. Under Home: the pages that log in to a server, set one up, move it, or update it over SSH.
// Logged in, a globe with the servers this account may use, and how they link, is the page's
// background: it shows in the room between the address and the connection.
//
// On a phone, what it connects through is a sheet pinned to the bottom of the screen; swiping
// it up (scrolling down) slides it over the connection to show the server's details.
import { useEffect, useRef, useState } from "react";
import { BackLevel, useBack } from "../back";
import type { NodeItem } from "../api";
import { useApp, type HomeSubPage } from "../context";
import { RouteDialog } from "../dialogs/RouteDialog";
import { useT } from "../i18n";
import { Page, useMediaQuery } from "../m3/components";
import { useIpCheck } from "../ip";
import { ConnectionHero, ConnectionThrough, useConnectionChoice, useServerDetails } from "./Connection";
import { IpCard } from "./IpInfo";
import { GlobeCanvas, GlobeWindow, useNodeGlobe } from "./NodeGlobe";
import { CreateServer, LoginForm, MoveServer, ServerCard, subPageAllowed, UpdateOverSsh } from "./ServerPages";

/** Scrolled further than this, the sheet counts as pulled up. */
const PULLED = 8;

/**
 * The sheet at the bottom of the page: how much of it shows before it is pulled up (`--peek` on
 * the page, from the top of the sheet to the end of its head), and pulling it up or down.
 */
function useHomeSheet(active: boolean, handle: boolean) {
  const homeRef = useRef<HTMLDivElement>(null);
  const sheetRef = useRef<HTMLDivElement>(null);
  const headRef = useRef<HTMLDivElement>(null);
  const [pulled, setPulled] = useState(false);
  const phone = useMediaQuery("(max-width: 599px)");

  // The head's height changes with what it shows; the handle above it comes and goes.
  useEffect(() => {
    const home = homeRef.current;
    const sheet = sheetRef.current;
    const head = headRef.current;
    if (!home || !sheet || !head) return;
    const measure = () => {
      const peek = `${head.offsetTop + head.offsetHeight}px`;
      if (home.style.getPropertyValue("--peek") !== peek) home.style.setProperty("--peek", peek);
    };
    measure();
    // Set in the next frame: setting it resizes the globe's room, which the globe observes, and
    // within this observer's callback that would be a resize loop.
    let frame = 0;
    const observer = new ResizeObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(measure);
    });
    // The sheet too: a wider page hides the handle, which moves the head without resizing it.
    observer.observe(head);
    observer.observe(sheet);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [handle]);

  useEffect(() => {
    const scroller = sheetRef.current?.closest(".page-scroll");
    if (!scroller) return;
    const onScroll = () => setPulled(scroller.scrollTop > PULLED);
    onScroll();
    scroller.addEventListener("scroll", onScroll, { passive: true });
    return () => scroller.removeEventListener("scroll", onScroll);
  }, []);

  /** Pulled up, the sheet's top reaches the top of the page (or as far as it goes). */
  const toggle = () => {
    const sheet = sheetRef.current;
    const scroller = sheet?.closest(".page-scroll");
    if (!sheet || !scroller) return;
    const top = sheet.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
    scroller.scrollTo({ top: pulled ? 0 : top, behavior: "smooth" });
  };
  // On a phone, back lets the sheet down before leaving the app.
  useBack(BackLevel.subPage, toggle, active && phone && pulled);
  return { homeRef, sheetRef, headRef, pulled, toggle };
}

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
  /** The server whose route from this device is shown. */
  const [route, setRoute] = useState<NodeItem | null>(null);
  const details = useServerDetails(choice, setRoute);
  // Checked while Home is hidden too: it stays mounted, so the address is fresh on return.
  const ip = useIpCheck();
  const back = () => onSub(null);
  const globe = useNodeGlobe({ active: !hidden && sub === null, user: choice.user });
  const onGlobe = view.session !== null;
  // Going back does nothing while a login, setup or move runs (the busy overlay is up).
  useBack(BackLevel.subPage, back, sub !== null && !hidden);

  // Logging in or setting up a server leaves its page; so do logging out or a move elsewhere.
  const open = sub !== null && subPageAllowed(sub, view) ? sub : null;
  useEffect(() => {
    if (sub !== null && open === null) onSub(null);
  }, [sub, open, onSub]);

  // The server's card is what pulling the sheet up shows: without one, there is nothing to pull.
  const hasServer = view.remote !== null;
  const sheet = useHomeSheet(!hidden && open === null, hasServer);

  /** A server sub-page: kept mounted, so going back keeps what was typed. */
  const shows = (page: HomeSubPage) => !hidden && open === page;
  return (
    <>
      <Page
        title={t("home.title")}
        hidden={hidden || open !== null}
        backdrop={onGlobe ? <GlobeCanvas globe={globe} /> : undefined}
      >
        <div className={onGlobe ? "home on-globe" : "home"} ref={sheet.homeRef}>
          {/* Where the page snaps back to with the sheet let down. */}
          <div className="home-snap" aria-hidden="true" />
          {/* The address and the connection fill the screen above the sheet's head; on a phone
              they stay put as the sheet is pulled up over them. */}
          <div className="home-fold">
            <IpCard ip={ip} />
            {onGlobe && <GlobeWindow globe={globe} />}
            <ConnectionHero choice={choice} />
          </div>
          <div className={hasServer ? "home-sheet has-body" : "home-sheet"} ref={sheet.sheetRef}>
            {hasServer && (
              <button
                type="button"
                className="home-sheet-handle"
                aria-expanded={sheet.pulled}
                aria-label={t(sheet.pulled ? "home.hideServer" : "home.showServer")}
                onClick={sheet.toggle}
              >
                <span aria-hidden="true" />
              </button>
            )}
            <div className="home-sheet-head" ref={sheet.headRef}>
              <ConnectionThrough choice={choice} onSub={onSub} />
            </div>
            <ServerCard details={details} onSub={onSub} />
          </div>
        </div>
      </Page>
      {route && !hidden && <RouteDialog node={route} onClose={() => setRoute(null)} />}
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
