// The IP address the internet sees from this device: a row on the Home page, always there, and
// on a tap the details (country, city, provider, …) with what each popular IP checking service,
// in Russia and worldwide, sees.
import { useState } from "react";
import type { IpReport } from "../api";
import { useApp } from "../context";
import { PlaceAvatar } from "../dialogs/ConnectionPicker";
import { useT, type Translate } from "../i18n";
import { summarize, type IpCheck, type IpSummary } from "../ip";
import {
  DetailList,
  Dialog,
  FormError,
  Hint,
  IconButton,
  LinearProgress,
  ListButton,
  SectionTitle,
  Spinner,
  type Detail,
} from "../m3/components";
import { countryName } from "./Connection";

/** Where the address is, as far as known: `Netherlands · Amsterdam, North Holland`. */
function placeText(t: Translate, s: Pick<IpSummary, "country" | "city" | "region">): string {
  const country = s.country ? countryName(s.country, t.locale) : null;
  const local = [s.city, s.region !== s.city ? s.region : null].filter(Boolean).join(", ");
  return [country, local].filter(Boolean).join(" · ");
}

/** The Home page's row: the address, where it is and whose network; opens the details. */
export function IpCard({ ip }: { ip: IpCheck }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const s = summarize(ip.reports);
  const headline = s.ip ?? (ip.running ? t("home.ip.checking") : t("home.ip.unknown"));
  // Short enough for a row on a phone: the country and provider (the city is in the details).
  const country = s.country ? countryName(s.country, t.locale) : null;
  const supporting = s.ip ? [country, s.isp].filter(Boolean).join(" · ") : (ip.error ?? "");
  const overline = t("home.ip.title");
  return (
    <>
      <ListButton
        leading={<PlaceAvatar country={s.country} icon="language" />}
        overline={overline}
        headline={headline}
        supporting={supporting || undefined}
        trailing={
          ip.running ? (
            <Spinner small />
          ) : s.others.length > 0 ? (
            <span className="tag warning label-medium">{t("home.ip.differs")}</span>
          ) : undefined
        }
        label={`${overline}: ${[headline, supporting].filter(Boolean).join(", ")}`}
        onClick={() => setOpen(true)}
      />
      {open && <IpDialog ip={ip} onClose={() => setOpen(false)} />}
    </>
  );
}

/** The details: what the services agree on, then each one's answer. */
function IpDialog({ ip, onClose }: { ip: IpCheck; onClose: () => void }) {
  const t = useT();
  const { copy, tunnel } = useApp();
  const s = summarize(ip.reports);
  const copyButton = (value: string, label: string) => (
    <IconButton icon="copy" label={t("common.copyLabel", { label })} onClick={() => copy(value)} />
  );
  const place = placeText(t, s);
  const rows: (Detail | null)[] = [
    s.ip
      ? { icon: "language", label: t("home.ip.address"), value: s.ip, action: copyButton(s.ip, t("home.ip.address")) }
      : null,
    s.ipv6
      ? { icon: "language", label: t("home.ip.ipv6"), value: s.ipv6, action: copyButton(s.ipv6, t("home.ip.ipv6")) }
      : null,
    place ? { icon: "locationOn", label: t("home.location"), value: place } : null,
    s.isp ? { icon: "settingsEthernet", label: t("home.ip.isp"), value: s.isp } : null,
    s.asn ? { icon: "hub", label: t("home.ip.asn"), value: s.asn } : null,
    s.timezone ? { icon: "timer", label: t("home.ip.timezone"), value: s.timezone } : null,
    s.hostname ? { icon: "dns", label: t("home.ip.hostname"), value: s.hostname } : null,
  ];
  const details = rows.filter((r): r is Detail => r !== null);
  const ru = ip.reports.filter((r) => r.group === "ru");
  const world = ip.reports.filter((r) => r.group === "world");
  const main = new Set([s.ip, s.ipv6].filter(Boolean));

  return (
    <Dialog
      title={t("home.ip.dialogTitle")}
      // No close button: a swipe down, a tap beside it or Escape hides it.
      dismissText=""
      sheetWhenCompact
      onDismiss={onClose}
      headerAction={<IconButton icon="sync" label={t("home.ip.checkAgain")} disabled={ip.running} onClick={ip.check} />}
    >
      <div className="ip-details" aria-busy={ip.running}>
        {ip.running && <LinearProgress label={t("home.ip.checking")} />}
        {ip.error && <FormError>{t("home.ip.failed", { error: ip.error })}</FormError>}
        {details.length > 0 ? (
          <DetailList rows={details} label={t("home.ip.dialogTitle")} />
        ) : (
          !ip.error && <Hint>{ip.running ? t("home.ip.checking") : t("home.ip.unknown")}</Hint>
        )}
        {s.others.length > 0 && (
          <Hint className="ip-note">{t(tunnel.state === "on" ? "home.ip.othersVpn" : "home.ip.othersDirect")}</Hint>
        )}
        {ip.checkedAt && !ip.running && (
          <p className="body-small ip-checked">
            {t("home.ip.checkedAt", {
              time: new Date(ip.checkedAt).toLocaleTimeString(t.locale, { hour: "2-digit", minute: "2-digit" }),
            })}
          </p>
        )}
        <ServiceList title={t("home.ip.servicesRu")} reports={ru} main={main} />
        <ServiceList title={t("home.ip.servicesWorld")} reports={world} main={main} />
      </div>
    </Dialog>
  );
}

/** Each service of a group with the address it sees, where it places it, and how fast it was. */
function ServiceList({ title, reports, main }: { title: string; reports: IpReport[]; main: Set<string | null> }) {
  const t = useT();
  if (reports.length === 0) return null;
  return (
    <section className="ip-services" aria-label={title}>
      <SectionTitle>{title}</SectionTitle>
      <ul>
        {reports.map((r) => {
          const differs = r.ip !== null && !main.has(r.ip);
          const where = r.country ? countryName(r.country, t.locale) : null;
          const supporting = !r.done
            ? t("home.ip.asking")
            : r.ip
              ? [r.ip, where].filter(Boolean).join(" · ")
              : (r.error ?? t("home.ip.unknown"));
          return (
            <li key={r.id} className="list-item ip-service">
              <PlaceAvatar country={r.country} icon="language" />
              <span className="list-text">
                <span className="list-headline">
                  <span className="title-medium">{r.name}</span>
                  {differs && <span className="tag warning label-medium">{t("home.ip.differs")}</span>}
                </span>
                <span className={r.done && !r.ip ? "body-medium ip-error" : "body-medium selectable"}>{supporting}</span>
                {r.site !== r.name && <span className="body-small">{r.site}</span>}
              </span>
              {!r.done ? (
                <Spinner small />
              ) : r.ms != null ? (
                <span className="conn-ping label-large">{t("workspace.tunnel.ping", { ms: r.ms })}</span>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
