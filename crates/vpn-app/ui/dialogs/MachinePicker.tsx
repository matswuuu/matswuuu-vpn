// Choosing the machine of a new cloud server: the provider's machine types as it lists them,
// cheapest first, each with what it costs per hour, day and month (where the provider publishes
// its prices). Flexible shapes then take their OCPUs and memory.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { errorText, type MachineForm, type MachineItem, type PriceItem } from "../api";
import { useT, type Translate } from "../i18n";
import { Button, Dialog, FormError, Hint, Icon, IconButton, LinearProgress, PickerField, TextField } from "../m3/components";

export const NO_MACHINE: MachineForm = { name: "", ocpus: "", memoryGb: "" };

type Machines =
  | { state: "idle" }
  | { state: "loading" }
  | { state: "ok"; list: MachineItem[] }
  | { state: "error"; message: string };

/** `m` as the form takes it: a flexible shape at its default (smallest) size. */
function machineForm(m: MachineItem): MachineForm {
  return m.flex ? { name: m.name, ocpus: String(m.flex.ocpus), memoryGb: String(m.flex.memoryGb) } : { ...NO_MACHINE, name: m.name };
}

/** The machine type offered first: the cheapest one in the free tier, else the cheapest. */
const preferred = (list: MachineItem[]) => list.find((m) => m.free) ?? list[0];

/** A whole number typed in `text`, if it is one from `min` to `max`. */
function count(text: string, min: number, max: number): number | null {
  const n = Number(text.trim());
  return text.trim() !== "" && Number.isInteger(n) && n >= min && n <= max ? n : null;
}

/** Per hour, of `m` at the size chosen in `form` (a flexible shape's default if none is). */
function hourly(price: PriceItem, m: MachineItem, form?: MachineForm): number {
  const ocpus = (form && Number(form.ocpus)) || m.flex?.ocpus || 0;
  const memory = (form && Number(form.memoryGb)) || m.flex?.memoryGb || 0;
  return m.flex ? price.hour + price.ocpuHour * ocpus + price.gbHour * memory : price.hour;
}

/** `value` in `currency`: small amounts to the tenth of a cent. */
function money(t: Translate, value: number, currency: string): string {
  try {
    return new Intl.NumberFormat(t.locale, {
      style: "currency",
      currency,
      minimumFractionDigits: 2,
      maximumFractionDigits: value < 1 ? 4 : 2,
    }).format(value);
  } catch {
    return `${value.toFixed(4)} ${currency}`;
  }
}

/** What `perHour` comes to per hour, day and month. */
function amounts(t: Translate, price: PriceItem, perHour: number) {
  const m = (v: number) => money(t, v, price.currency);
  return { hour: m(perHour), day: m(perHour * 24), month: m(perHour * price.hoursPerMonth) };
}

/** One line: `$0.0104/h · $0.25/day · $7.59/month`, or "Free". */
function priceLine(t: Translate, price: PriceItem, perHour: number): string {
  return perHour === 0 ? t("forms.machine.free") : t("forms.machine.price", amounts(t, price, perHour));
}

/** A machine type's price in the list, one amount per line. */
function PriceColumn({ m }: { m: MachineItem }) {
  const t = useT();
  if (!m.price) return <span className="machine-price body-small">{t("forms.machine.noPrice")}</span>;
  const perHour = hourly(m.price, m);
  if (perHour === 0) return <span className="machine-price label-large">{t("forms.machine.free")}</span>;
  const a = amounts(t, m.price, perHour);
  return (
    <span className="machine-price">
      {m.flex && <span className="body-small">{t("forms.machine.from")}</span>}
      <span className="label-large">{t("forms.machine.perMonth", { price: a.month })}</span>
      <span className="body-small">{t("forms.machine.perDay", { price: a.day })}</span>
      <span className="body-small">{t("forms.machine.perHour", { price: a.hour })}</span>
    </span>
  );
}

/** Whether `m` matches every word of `query` (its name, size, processor, ...). */
function matches(m: MachineItem, query: string): boolean {
  const text = `${m.name} ${m.specs} ${m.details}`.toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => text.includes(word));
}

/** The machine types to choose from, with a search; a bottom sheet on phones. */
function MachinePicker({
  machines,
  current,
  onPick,
  onReload,
  onClose,
}: {
  machines: Machines;
  current: string;
  onPick: (m: MachineItem) => void;
  onReload: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const [query, setQuery] = useState("");
  const list = machines.state === "ok" ? machines.list : [];
  const shown = useMemo(() => list.filter((m) => matches(m, query)), [list, query]);
  const priced = list.some((m) => m.price);
  const hours = list.find((m) => m.price)?.price?.hoursPerMonth ?? 730;
  return (
    <Dialog
      title={t("forms.machine.title")}
      dismissText=""
      sheetWhenCompact
      onDismiss={onClose}
      headerAction={
        <IconButton icon="sync" label={t("forms.machine.reload")} disabled={machines.state === "loading"} onClick={onReload} />
      }
    >
      {machines.state === "loading" && <LinearProgress label={t("forms.machine.loading")} />}
      {machines.state === "error" && (
        <>
          <FormError>{machines.message}</FormError>
          <Button icon="sync" onClick={onReload}>
            {t("forms.machine.reload")}
          </Button>
        </>
      )}
      {machines.state === "ok" && (
        <>
          <TextField
            label={t("forms.machine.search")}
            value={query}
            onChange={setQuery}
            placeholder={t("forms.machine.searchPlaceholder")}
            hint={t("forms.machine.count", { shown: shown.length, total: list.length })}
          />
          <Hint>{priced ? t("forms.machine.priceNote", { hours }) : t("forms.machine.noPrices")}</Hint>
          {shown.length === 0 && <Hint>{t("forms.machine.none")}</Hint>}
          <ul className="picker-list" aria-label={t("forms.machine.title")}>
            {shown.map((m) => {
              const selected = m.name === current;
              return (
                <li key={m.name}>
                  <button
                    type="button"
                    className={selected ? "picker-item state-layer selected" : "picker-item state-layer"}
                    aria-current={selected ? "true" : undefined}
                    onClick={() => onPick(m)}
                  >
                    <span className="list-text">
                      <span className="list-headline">
                        <span className="title-medium">{m.name}</span>
                        {m.free && <span className="tag label-medium success">{t("forms.machine.freeTier")}</span>}
                      </span>
                      <span className="body-medium">{m.specs}</span>
                      {m.details && <span className="body-small">{m.details}</span>}
                    </span>
                    <PriceColumn m={m} />
                    {selected && <Icon name="check" />}
                  </button>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </Dialog>
  );
}

/**
 * The machine type of a new cloud server, chosen from what `load` lists: a field that opens the
 * picker, the price of what is chosen, and a flexible shape's OCPUs and memory. A new `source`
 * (another account) lists them again, and drops the choice.
 */
export function MachineField({
  value,
  onChange,
  load,
  source,
  eager,
  blocked,
}: {
  value: MachineForm;
  onChange: (m: MachineForm) => void;
  load: () => Promise<MachineItem[]>;
  /** Where the list comes from: when it changes, the list is loaded again. */
  source: string;
  /** Load the list right away (else when the picker opens), and pick the preferred type. */
  eager?: boolean;
  /** Why the list can't be loaded yet. */
  blocked?: string;
}) {
  const t = useT();
  const [machines, setMachines] = useState<Machines>({ state: "idle" });
  const [open, setOpen] = useState(false);
  const latest = useRef({ load, onChange, value });
  latest.current = { load, onChange, value };
  // Only the newest load counts: the account may change while one runs.
  const loads = useRef(0);

  const reload = useCallback(() => {
    const n = ++loads.current;
    setMachines({ state: "loading" });
    latest.current.load().then(
      (list) => {
        if (n !== loads.current) return;
        setMachines({ state: "ok", list });
        const first = preferred(list);
        if (!latest.current.value.name && first) latest.current.onChange(machineForm(first));
      },
      (e) => {
        if (n === loads.current) setMachines({ state: "error", message: errorText(e) });
      },
    );
  }, []);

  const loadedFor = useRef(source);
  useEffect(() => {
    if (loadedFor.current !== source) {
      loadedFor.current = source;
      loads.current++;
      setMachines({ state: "idle" });
      if (latest.current.value.name) latest.current.onChange(NO_MACHINE);
    }
    if (eager && !blocked) reload();
  }, [source, eager, blocked, reload]);

  const list = machines.state === "ok" ? machines.list : [];
  const chosen = list.find((m) => m.name === value.name);
  const flex = chosen?.flex ?? null;
  const ocpus = flex ? count(value.ocpus, flex.minOcpus, flex.maxOcpus) : null;
  const memory = flex ? count(value.memoryGb, flex.minMemoryGb, flex.maxMemoryGb) : null;

  const shownValue = !value.name
    ? t("forms.machine.choose")
    : chosen
      ? `${chosen.name} · ${flex ? `${value.ocpus || "?"} OCPU · ${value.memoryGb || "?"} GB` : chosen.specs}`
      : value.name;
  let hint: string | undefined;
  if (blocked) hint = blocked;
  else if (machines.state === "loading") hint = t("forms.machine.loading");
  else if (chosen?.price && (!flex || (ocpus !== null && memory !== null)))
    hint = [priceLine(t, chosen.price, hourly(chosen.price, chosen, value)), chosen.free ? t("forms.machine.freeTier") : ""]
      .filter(Boolean)
      .join(" · ");
  else if (chosen?.free) hint = t("forms.machine.freeTier");

  const openPicker = () => {
    setOpen(true);
    if (machines.state === "idle" || machines.state === "error") reload();
  };
  const set = (key: "ocpus" | "memoryGb", v: string) => onChange({ ...value, [key]: v });

  return (
    <>
      <PickerField
        label={t("forms.machine.label")}
        value={shownValue}
        onClick={openPicker}
        disabled={!!blocked}
        leadingIcon="dns"
        hint={hint}
        error={machines.state === "error" && !open ? machines.message : undefined}
      />
      {flex && (
        <div className="row split">
          <TextField
            label={t("forms.machine.ocpus")}
            required
            inputMode="numeric"
            value={value.ocpus}
            onChange={(v) => set("ocpus", v)}
            hint={t("forms.machine.ocpusHint", { min: flex.minOcpus, max: flex.maxOcpus })}
            error={value.ocpus && ocpus === null ? t("forms.machine.outOfRange", { min: flex.minOcpus, max: flex.maxOcpus }) : undefined}
          />
          <TextField
            label={t("forms.machine.memory")}
            required
            inputMode="numeric"
            value={value.memoryGb}
            onChange={(v) => set("memoryGb", v)}
            hint={t("forms.machine.memoryHint", {
              min: flex.minMemoryGb,
              max: flex.maxMemoryGb,
              perMin: flex.minMemoryPerOcpuGb,
              perMax: flex.maxMemoryPerOcpuGb,
            })}
            error={
              value.memoryGb && memory === null
                ? t("forms.machine.outOfRange", { min: flex.minMemoryGb, max: flex.maxMemoryGb })
                : undefined
            }
          />
        </div>
      )}
      {open && (
        <MachinePicker
          machines={machines}
          current={value.name}
          onPick={(m) => {
            if (m.name !== value.name) onChange(machineForm(m));
            setOpen(false);
          }}
          onReload={reload}
          onClose={() => setOpen(false)}
        />
      )}
    </>
  );
}
