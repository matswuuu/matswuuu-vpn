// Material Design 3 components: buttons, cards, lists, fields, selection controls,
// navigation, app bars, dialogs, snackbars and progress. Styles are in m3.css.
import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type UIEventHandler,
} from "react";
import { createPortal } from "react-dom";
import { Icons, type IconName } from "./icons";
import { BackLevel, useBack } from "../back";
import { useT } from "../i18n";

const cx = (...classes: (string | false | null | undefined)[]) =>
  classes.filter(Boolean).join(" ");

// ---- basics ---------------------------------------------------------------------------------

export function Icon({ name, small }: { name: IconName; small?: boolean }) {
  const style = { "--icon": `url("${Icons[name]}")` } as CSSProperties;
  return <span className={cx("icon", small && "small")} style={style} aria-hidden="true" />;
}

export function Divider() {
  return <hr className="divider" />;
}

/** A tag's color: secondary by default, or a status. */
export type TagTone = "success" | "warning" | "error";

/** A tag on a list item: its text, optionally in a status color. */
export type TagItem = string | { text: string; tone: TagTone };

function Tag({ children, tone }: { children: ReactNode; tone?: TagTone }) {
  return <span className={cx("tag label-medium", tone)}>{children}</span>;
}

export function Hint({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cx("body-medium pre-line", className)}>{children}</p>;
}

export function SectionTitle({ children }: { children: ReactNode }) {
  return <h3 className="title-medium">{children}</h3>;
}

/**
 * Shown where there is nothing yet: an icon, an optional title, what to do, and `actions`
 * to do it. `inline` makes it one line, for inside a list or a card.
 */
export function EmptyState({
  icon = "info",
  title,
  actions,
  inline,
  children,
}: {
  icon?: IconName;
  title?: string;
  actions?: ReactNode;
  inline?: boolean;
  children: ReactNode;
}) {
  if (inline) {
    return (
      <div className="empty-state inline">
        <Icon name={icon} />
        <p className="body-medium">{children}</p>
      </div>
    );
  }
  return (
    <div className="empty-state">
      <span className="empty-state-icon">
        <Icon name={icon} />
      </span>
      {title && <h2 className="title-medium">{title}</h2>}
      <p className="body-medium pre-line">{children}</p>
      {actions && <div className="actions">{actions}</div>}
    </div>
  );
}

/** An error in a form or a card: on the error container, with an icon (not color alone). */
export function FormError({ children }: { children: ReactNode }) {
  return (
    <div className="form-error body-medium" role="alert">
      <Icon name="error" small />
      <span>{children}</span>
    </div>
  );
}

// ---- buttons --------------------------------------------------------------------------------

type ButtonVariant = "filled" | "tonal" | "outlined" | "text";

interface ButtonProps {
  children: ReactNode;
  icon?: IconName;
  variant?: ButtonVariant;
  disabled?: boolean;
  /** Colors a text button with the error role. */
  destructive?: boolean;
  onClick?: () => void;
}

export function Button({ children, icon, variant = "text", disabled, destructive, onClick }: ButtonProps) {
  return (
    <button
      type="button"
      className={cx(
        "btn state-layer",
        `btn-${variant}`,
        icon && "with-icon",
        destructive && "destructive",
      )}
      disabled={disabled}
      onClick={onClick}
    >
      {icon && <Icon name={icon} small />}
      <span>{children}</span>
    </button>
  );
}

/** Standard icon button; `label` is its accessible name and tooltip. */
export function IconButton({
  icon,
  label,
  disabled,
  destructive,
  onClick,
}: {
  icon: IconName;
  label: string;
  disabled?: boolean;
  destructive?: boolean;
  onClick?: () => void;
}) {
  return (
    <button
      type="button"
      className={cx("icon-btn state-layer", destructive && "destructive")}
      aria-label={label}
      title={label}
      disabled={disabled}
      onClick={onClick}
    >
      <Icon name={icon} />
    </button>
  );
}

/** An action that is a labelled text button, or an icon button where there is no room. */
export function Action(props: ButtonProps & { icon: IconName; label?: string; narrow: boolean }) {
  const { narrow, label, children, ...rest } = props;
  if (narrow) {
    return (
      <IconButton
        icon={rest.icon}
        label={label ?? String(children)}
        disabled={rest.disabled}
        destructive={rest.destructive}
        onClick={rest.onClick}
      />
    );
  }
  return <Button {...rest}>{children}</Button>;
}

/** Extended floating action button. */
export function ExtendedFab({
  icon,
  children,
  disabled,
  onClick,
}: {
  icon: IconName;
  children: ReactNode;
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className="fab state-layer" disabled={disabled} onClick={onClick}>
      <Icon name={icon} />
      <span>{children}</span>
    </button>
  );
}

/** Single-select segmented button; `selected` is -1 for none. */
export function SegmentedButton({
  options,
  icons,
  selected,
  onSelect,
  label,
}: {
  options: string[];
  /** An icon per option, replaced by a check mark while it is selected. */
  icons?: IconName[];
  selected: number;
  onSelect: (i: number) => void;
  label: string;
}) {
  // A radio group: arrow keys move the choice, and only the chosen segment is a tab stop.
  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = (Math.max(0, selected) + step + options.length) % options.length;
    onSelect(next);
    (e.currentTarget.children[next] as HTMLElement | undefined)?.focus();
  };
  return (
    <div className="segmented" role="radiogroup" aria-label={label} onKeyDown={onKeyDown}>
      {options.map((option, i) => {
        const icon = i === selected ? "check" : icons?.[i];
        return (
          <button
            key={option}
            type="button"
            role="radio"
            aria-checked={i === selected}
            tabIndex={i === Math.max(0, selected) ? 0 : -1}
            className="segment state-layer"
            onClick={() => onSelect(i)}
          >
            {icon && <Icon name={icon} small />}
            <span>{option}</span>
          </button>
        );
      })}
    </div>
  );
}

// ---- menus ----------------------------------------------------------------------------------

export interface MenuItem {
  label: string;
  icon?: IconName;
  destructive?: boolean;
  disabled?: boolean;
  /** Supporting text at the item's end, such as a ping. */
  trailing?: string;
  /** The current one of a choice: marked with a check. */
  selected?: boolean;
  onClick: () => void;
}

/**
 * A menu (https://m3.material.io/components/menus) under `anchor`, or over it when there is no
 * room below. Arrow keys move through the items; Escape, a click elsewhere, back and choosing
 * an item close it.
 */
export function Menu({ anchor, items, onClose }: { anchor: HTMLElement; items: MenuItem[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const [at, setAt] = useState<CSSProperties>({ visibility: "hidden" });
  useBack(BackLevel.dialog, onClose);
  useLayoutEffect(() => {
    const menu = ref.current;
    if (!menu) return;
    const a = anchor.getBoundingClientRect();
    const m = menu.getBoundingClientRect();
    const below = a.bottom + m.height + 8 <= window.innerHeight;
    const top = below ? a.bottom : Math.max(8, a.top - m.height);
    // Its end lines up with the anchor's end (the anchor is usually a trailing button).
    const left = Math.min(Math.max(8, a.right - m.width), window.innerWidth - m.width - 8);
    setAt({ top, left });
  }, [anchor]);
  // Once placed (a hidden element can't take focus), the first item takes it.
  const placed = at.visibility !== "hidden";
  useEffect(() => {
    if (placed) ref.current?.querySelector<HTMLElement>("button:not(:disabled)")?.focus();
  }, [placed]);
  useEffect(() => {
    const away = (e: PointerEvent) => {
      if (!ref.current?.contains(e.target as Node) && !anchor.contains(e.target as Node)) onClose();
    };
    const close = () => onClose();
    window.addEventListener("pointerdown", away, true);
    window.addEventListener("resize", close);
    window.addEventListener("scroll", close, true);
    return () => {
      window.removeEventListener("pointerdown", away, true);
      window.removeEventListener("resize", close);
      window.removeEventListener("scroll", close, true);
    };
  }, [anchor, onClose]);
  const onKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    const buttons = [...(ref.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? [])];
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const go = (j: number) => buttons[(j + buttons.length) % buttons.length]?.focus();
    if (e.key === "ArrowDown") go(i + 1);
    else if (e.key === "ArrowUp") go(i - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(buttons.length - 1);
    else if (e.key === "Escape" || e.key === "Tab") {
      onClose();
      anchor.focus();
    } else return;
    e.preventDefault();
    e.stopPropagation();
  };
  return createPortal(
    <div ref={ref} className="menu" role="menu" style={at} onKeyDown={onKeyDown}>
      {items.map((item, i) => (
        <button
          key={`${i}:${item.label}`}
          type="button"
          role={item.selected === undefined ? "menuitem" : "menuitemradio"}
          aria-checked={item.selected}
          className={cx("menu-item state-layer label-large", item.destructive && "destructive", item.selected && "selected")}
          disabled={item.disabled}
          onClick={() => {
            onClose();
            item.onClick();
          }}
        >
          {item.icon && <Icon name={item.icon} />}
          <span className="menu-label">{item.label}</span>
          {item.trailing && <span className="menu-trailing body-medium">{item.trailing}</span>}
          {item.selected && <Icon name="check" />}
        </button>
      ))}
    </div>,
    document.body,
  );
}

/** An icon button ("More options") that opens a menu of less used actions. */
export function OverflowMenu({ items, label }: { items: MenuItem[]; label?: string }) {
  const t = useT();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const name = label ?? t("common.more");
  return (
    <>
      <button
        type="button"
        className="icon-btn state-layer"
        aria-label={name}
        title={name}
        aria-haspopup="menu"
        aria-expanded={anchor !== null}
        onClick={(e) => setAnchor(anchor ? null : e.currentTarget)}
      >
        <Icon name="moreVert" />
      </button>
      {anchor && <Menu anchor={anchor} items={items} onClose={() => setAnchor(null)} />}
    </>
  );
}

// ---- containers -----------------------------------------------------------------------------

export function Card({
  children,
  kind = "outlined",
  selected,
  roomy,
}: {
  children: ReactNode;
  kind?: "outlined" | "filled";
  selected?: boolean;
  roomy?: boolean;
}) {
  return (
    <section className={cx("card", kind === "filled" && "filled", selected && "selected", roomy && "roomy")}>
      {children}
    </section>
  );
}

export function Actions({ children, start }: { children: ReactNode; start?: boolean }) {
  return <div className={cx("actions", start && "start")}>{children}</div>;
}

/**
 * A group of related fields on a form page: a subheader, optional supporting text, then the
 * fields.
 */
export function FormSection({
  title,
  supporting,
  children,
}: {
  title: string;
  supporting?: ReactNode;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section className="form-section" aria-labelledby={id}>
      <div className="form-section-header">
        <h2 id={id} className="title-small">
          {title}
        </h2>
        {supporting && <p className="body-medium">{supporting}</p>}
      </div>
      {children}
    </section>
  );
}

/** A form on a page of its own: width-capped, its sections apart and its actions last. */
export function Form({ children }: { children: ReactNode }) {
  return <div className="form">{children}</div>;
}

type AvatarColor = "primary" | "secondary" | "tertiary";

/**
 * A list item: a leading avatar icon, headline with optional tags, supporting text, then
 * any trailing children.
 */
export function ListItem({
  icon,
  avatar = "primary",
  headline,
  supporting,
  tags = [],
  children,
  onClick,
  expanded,
}: {
  icon?: IconName;
  avatar?: AvatarColor;
  headline: string;
  supporting?: string;
  tags?: TagItem[];
  children?: ReactNode;
  onClick?: () => void;
  expanded?: boolean;
}) {
  const content = (
    <>
      {icon && (
        <span className={cx("avatar", avatar !== "primary" && avatar)}>
          <Icon name={icon} />
        </span>
      )}
      <span className="list-text">
        <span className="list-headline">
          <span className="title-medium">{headline}</span>
          {tags.map((t) =>
            typeof t === "string" ? (
              <Tag key={t}>{t}</Tag>
            ) : (
              <Tag key={t.text} tone={t.tone}>
                {t.text}
              </Tag>
            ),
          )}
        </span>
        {supporting && <span className="body-medium list-supporting">{supporting}</span>}
      </span>
      {children}
    </>
  );
  if (onClick) {
    return (
      <div
        className="list-item clickable state-layer"
        role="button"
        tabIndex={0}
        aria-expanded={expanded}
        onClick={onClick}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onClick();
          }
        }}
      >
        {content}
      </div>
    );
  }
  return <div className="list-item">{content}</div>;
}

/**
 * A list item that opens something (a sub-page, a picker): a whole-row button on its own
 * surface, with a leading avatar, headline, supporting text, optional trailing text, and a
 * chevron. `filled` puts it on a surface container instead of an outline.
 */
export function ListButton({
  icon,
  leading,
  overline,
  headline,
  supporting,
  trailing,
  filled,
  disabled,
  label,
  onClick,
}: {
  icon?: IconName;
  /** Replaces the icon avatar (e.g. a country's code). */
  leading?: ReactNode;
  /** A small label over the headline. */
  overline?: string;
  headline: string;
  supporting?: ReactNode;
  trailing?: ReactNode;
  filled?: boolean;
  disabled?: boolean;
  /** Accessible name, when the visible text alone doesn't say it. */
  label?: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className={cx("list-button state-layer", filled && "filled")}
      disabled={disabled}
      aria-label={label}
      onClick={onClick}
    >
      {leading ??
        (icon && (
          <span className="avatar secondary" aria-hidden="true">
            <Icon name={icon} />
          </span>
        ))}
      <span className="list-text">
        {overline && <span className="body-small">{overline}</span>}
        <span className="title-medium">{headline}</span>
        {supporting && <span className="body-medium">{supporting}</span>}
      </span>
      {trailing}
      {!disabled && <Icon name="chevronRight" />}
    </button>
  );
}

export interface Detail {
  icon: IconName;
  label: string;
  value: ReactNode;
  /** An action at the row's end (an icon button). */
  action?: ReactNode;
}

/** Facts as label over value, one per row with a leading icon (a description list). */
export function DetailList({ rows, label }: { rows: Detail[]; label?: string }) {
  return (
    <dl className="detail-list" aria-label={label}>
      {rows.map((r) => (
        <div key={r.label} className="detail-row">
          <Icon name={r.icon} />
          <div className="detail-text">
            <dt className="body-small">{r.label}</dt>
            <dd className="body-large selectable">{r.value}</dd>
          </div>
          {r.action}
        </div>
      ))}
    </dl>
  );
}

// ---- fields ---------------------------------------------------------------------------------

/** Supporting text under a field; in the error state it is the error message. */
function Supporting({ id, error, children }: { id: string; error?: string; children?: ReactNode }) {
  const text = error || children;
  if (!text) return null;
  return (
    <div id={id} className="field-support body-small pre-line" role={error ? "alert" : undefined}>
      {text}
    </div>
  );
}

/** The outline, with a notch the floating label sits in once it is up. */
function Outline({ label }: { label?: string }) {
  return (
    <fieldset aria-hidden="true" className={label ? undefined : "no-label"}>
      {label && (
        <legend>
          <span>{label}</span>
        </legend>
      )}
    </fieldset>
  );
}

/** The label: in the field while it is empty and unfocused, then up in the outline's notch. */
function FloatingLabel({ htmlFor, label, required }: { htmlFor: string; label?: string; required?: boolean }) {
  if (!label) return null;
  return (
    <label htmlFor={htmlFor} className="field-label-text">
      {label}
      {required && <span aria-hidden="true">*</span>}
    </label>
  );
}

interface FieldProps {
  label?: string;
  /** Supporting text; an `error` replaces it. */
  hint?: ReactNode;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  /** Marks the label with an asterisk. */
  required?: boolean;
  /** Puts the field in the error state, with this as its supporting text. */
  error?: string;
  leadingIcon?: IconName;
}

const fullLabel = (label: string | undefined, required: boolean | undefined) =>
  label && required ? `${label}*` : label;

const fieldClass = (p: { disabled?: boolean; error?: string; leading?: boolean; trailing?: boolean; up: boolean }) =>
  cx(
    "field",
    p.disabled && "disabled",
    p.error && "error",
    p.leading && "has-leading",
    p.trailing && "has-trailing",
    p.up && "populated",
  );

/**
 * Outlined text field (https://m3.material.io/components/text-fields). A password field gets a
 * trailing button that shows or hides it; the error state a trailing error icon.
 */
export function TextField({
  label,
  hint,
  value,
  onChange,
  placeholder,
  disabled,
  required,
  error,
  leadingIcon,
  type = "text",
  inputMode,
  autoFocus,
  onEnter,
  onBlur,
}: FieldProps & {
  type?: "text" | "password" | "url";
  inputMode?: "none" | "text" | "tel" | "url" | "email" | "numeric" | "decimal" | "search";
  autoFocus?: boolean;
  onEnter?: () => void;
  onBlur?: () => void;
}) {
  const t = useT();
  const id = useId();
  const [shown, setShown] = useState(false);
  const password = type === "password";
  const shownLabel = fullLabel(label, required);
  const describedBy = hint || error ? `${id}-hint` : undefined;
  return (
    <div
      className={fieldClass({
        disabled,
        error,
        leading: !!leadingIcon,
        trailing: password || !!error,
        up: value !== "" || !!placeholder,
      })}
    >
      <div className="field-box">
        {leadingIcon && (
          <span className="leading">
            <Icon name={leadingIcon} />
          </span>
        )}
        <input
          id={id}
          type={password && shown ? "text" : type}
          inputMode={inputMode}
          value={value}
          placeholder={placeholder}
          disabled={disabled}
          required={required}
          autoFocus={autoFocus}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          onBlur={onBlur}
          onKeyDown={onEnter ? (e) => e.key === "Enter" && onEnter() : undefined}
        />
        <FloatingLabel htmlFor={id} label={label} required={required} />
        {password ? (
          <span className="trailing-action">
            <IconButton
              icon={shown ? "visibilityOff" : "visibility"}
              label={t(shown ? "common.hide" : "common.show", { label: label ?? t("common.password") })}
              disabled={disabled}
              onClick={() => setShown(!shown)}
            />
          </span>
        ) : (
          error && (
            <span className="trailing">
              <Icon name="error" />
            </span>
          )
        )}
        <Outline label={shownLabel} />
      </div>
      <Supporting id={`${id}-hint`} error={error}>
        {hint}
      </Supporting>
    </div>
  );
}

/** Outlined multi-line field; `code` makes it monospace without wrapping. */
export function TextArea({
  label,
  hint,
  value,
  onChange,
  placeholder,
  disabled,
  required,
  error,
  rows = 5,
  mono,
  code,
  readOnly,
  onBlur,
}: Omit<FieldProps, "onChange" | "leadingIcon"> & {
  onChange?: (value: string) => void;
  rows?: number;
  mono?: boolean;
  code?: boolean;
  readOnly?: boolean;
  onBlur?: () => void;
}) {
  const id = useId();
  const shownLabel = fullLabel(label, required);
  return (
    <div className={cx(fieldClass({ disabled, error, up: value !== "" || !!placeholder || !!readOnly }), "multiline")}>
      <div className="field-box">
        <textarea
          id={id}
          className={cx((mono || code) && "mono", code && "no-wrap")}
          value={value}
          rows={rows}
          placeholder={placeholder}
          disabled={disabled}
          required={required}
          readOnly={readOnly}
          aria-invalid={error ? true : undefined}
          aria-describedby={hint || error ? `${id}-hint` : undefined}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          onChange={(e) => onChange?.(e.target.value)}
          onBlur={onBlur}
        />
        <FloatingLabel htmlFor={id} label={label} required={required} />
        <Outline label={shownLabel} />
      </div>
      <Supporting id={`${id}-hint`} error={error}>
        {hint}
      </Supporting>
    </div>
  );
}

export interface Choice<V extends string = string> {
  value: V;
  label: string;
}

/** Exposed dropdown menu, on the platform's own menu; plain strings are their own labels. */
export function Select<V extends string>({
  label,
  hint,
  value,
  onChange,
  options,
  disabled,
  required,
  error,
  leadingIcon,
}: Omit<FieldProps, "placeholder" | "value" | "onChange"> & {
  value: V;
  onChange: (value: V) => void;
  options: readonly (Choice<V> | V)[];
}) {
  const id = useId();
  const choices = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o));
  const empty = choices.length === 0;
  const shownLabel = fullLabel(label, required);
  return (
    <div
      className={fieldClass({
        disabled: disabled || empty,
        error,
        leading: !!leadingIcon,
        trailing: true,
        up: true,
      })}
    >
      <div className="field-box">
        {leadingIcon && (
          <span className="leading">
            <Icon name={leadingIcon} />
          </span>
        )}
        <select
          id={id}
          value={empty ? "" : value}
          disabled={disabled || empty}
          required={required}
          aria-invalid={error ? true : undefined}
          aria-describedby={hint || error ? `${id}-hint` : undefined}
          onChange={(e) => onChange(e.target.value as V)}
        >
          {empty && <option value="">—</option>}
          {choices.map((c) => (
            <option key={c.value} value={c.value}>
              {c.label}
            </option>
          ))}
        </select>
        <FloatingLabel htmlFor={id} label={label} required={required} />
        <span className="trailing">
          <Icon name={error ? "error" : "expandMore"} />
        </span>
        <Outline label={shownLabel} />
      </div>
      <Supporting id={`${id}-hint`} error={error}>
        {hint}
      </Supporting>
    </div>
  );
}

/**
 * A field that looks like a Select but runs `onClick` (opens a dialog) instead of choosing
 * from a native list: `value` is what it shows.
 */
export function PickerField({
  label,
  value,
  onClick,
  disabled,
  leadingIcon,
  hint,
  error,
}: {
  label?: string;
  value: string;
  onClick?: () => void;
  disabled?: boolean;
  leadingIcon?: IconName;
  hint?: ReactNode;
  error?: string;
}) {
  const id = useId();
  return (
    <div className={fieldClass({ disabled, error, leading: !!leadingIcon, trailing: true, up: true })}>
      <div className="field-box">
        {leadingIcon && (
          <span className="leading">
            <Icon name={leadingIcon} />
          </span>
        )}
        <button
          type="button"
          id={id}
          className="field-picker"
          disabled={disabled}
          aria-invalid={error ? true : undefined}
          aria-describedby={hint || error ? `${id}-hint` : undefined}
          onClick={onClick}
        >
          {value}
        </button>
        <span className="trailing">
          <Icon name={error ? "error" : "expandMore"} />
        </span>
        <Outline label={label} />
      </div>
      <Supporting id={`${id}-hint`} error={error}>
        {hint}
      </Supporting>
    </div>
  );
}

// ---- selection controls ---------------------------------------------------------------------

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      className="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
    />
  );
}

/** A label and supporting text with a trailing switch; the whole row toggles it. */
export function SwitchItem({
  text,
  supporting,
  checked,
  onChange,
}: {
  text: string;
  supporting?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="switch-item" onClick={() => onChange(!checked)}>
      <div className="list-text">
        <span className="body-large">{text}</span>
        {supporting && <span className="body-medium">{supporting}</span>}
      </div>
      <Switch checked={checked} onChange={onChange} label={text} />
    </div>
  );
}

export function Checkbox({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="check-item">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="body-large">{label}</span>
    </label>
  );
}

// ---- navigation -----------------------------------------------------------------------------

export interface Destination<P extends string> {
  page: P;
  label: string;
  icon: IconName;
  activeIcon: IconName;
  /** A dot on the icon: its color (a CSS color) and what it means, for screen readers. */
  badge?: { color: string; label: string };
}

export type NavigationKind = "bar" | "rail" | "drawer";

/**
 * Navigation (https://m3.material.io/components/navigation-rail): a bar at the bottom of
 * compact windows, a rail in medium and expanded ones, and the expanded rail (labels beside
 * the icons) in large ones. `brand` tops the rail and the drawer.
 */
export function Navigation<P extends string>({
  destinations,
  current,
  onNavigate,
  kind,
  label,
  brand,
}: {
  destinations: Destination<P>[];
  current: P;
  onNavigate: (page: P) => void;
  kind: NavigationKind;
  label: string;
  brand?: { icon: IconName; name: string };
}) {
  const className = kind === "bar" ? "nav-bar" : kind === "rail" ? "nav-rail" : "nav-drawer";
  return (
    <nav className={className} aria-label={label}>
      {brand && kind !== "bar" && (
        <div className="nav-brand" title={brand.name}>
          <span className="nav-brand-mark" aria-hidden="true">
            <Icon name={brand.icon} />
          </span>
          {kind === "drawer" && <span className="title-medium">{brand.name}</span>}
        </div>
      )}
      {destinations.map((d) => {
        const active = d.page === current;
        return (
          <button
            key={d.page}
            type="button"
            className="nav-item"
            aria-current={active ? "page" : undefined}
            aria-label={d.badge ? `${d.label}, ${d.badge.label}` : undefined}
            title={kind === "rail" ? d.label : undefined}
            onClick={() => onNavigate(d.page)}
          >
            <span className="nav-indicator">
              <Icon name={active ? d.activeIcon : d.icon} />
              {d.badge && kind !== "drawer" && (
                <span className="nav-badge" style={{ "--badge": d.badge.color } as CSSProperties} />
              )}
            </span>
            <span className="label-medium">{d.label}</span>
            {d.badge && kind === "drawer" && (
              <span className="nav-badge" style={{ "--badge": d.badge.color } as CSSProperties} />
            )}
          </button>
        );
      })}
    </nav>
  );
}

/**
 * A screen: a scrolling, width-capped column, and an optional extended FAB for the screen's
 * main action, under a top app bar. `title` only labels the page for accessibility; it isn't
 * shown, but the bar keeps its height so content sits where it did. `onBack` adds a leading
 * back button, for a page under another.
 * With `fill` the children get all the room under the bar, unscrolled (e.g. a canvas).
 */
export function Page({
  title,
  hidden,
  fab,
  onBack,
  backDisabled,
  fill,
  wide,
  actions,
  backdrop,
  children,
}: {
  title: string;
  hidden?: boolean;
  fab?: ReactNode;
  onBack?: () => void;
  backDisabled?: boolean;
  fill?: boolean;
  /** Content may be wider, for a page laid out in two panes on large windows. */
  wide?: boolean;
  /** Trailing actions of the top app bar (icon buttons). */
  actions?: ReactNode;
  /**
   * What fills the whole page behind the bar and the content. The content then lets the
   * pointer through to it, except on what it has there (cards, buttons, text).
   */
  backdrop?: ReactNode;
  children?: ReactNode;
}) {
  const t = useT();
  const [scrolled, setScrolled] = useState(false);
  const onScroll: UIEventHandler<HTMLDivElement> = (e) =>
    setScrolled(e.currentTarget.scrollTop > 0);
  return (
    <main
      className={cx("page", fab != null && "has-fab", wide && "wide", backdrop != null && "has-backdrop")}
      hidden={hidden}
      aria-label={title}
    >
      {backdrop != null && <div className="page-backdrop">{backdrop}</div>}
      <header className={cx("top-app-bar", scrolled && "scrolled")}>
        {onBack && <IconButton icon="arrowBack" label={t("common.back")} disabled={backDisabled} onClick={onBack} />}
        {actions && <div className="top-app-bar-actions">{actions}</div>}
      </header>
      {fill ? (
        <div className="page-fill">{children}</div>
      ) : (
        <div className="page-scroll" onScroll={onScroll}>
          <div className="page-content">{children}</div>
        </div>
      )}
      {fab}
    </main>
  );
}

// ---- feedback -------------------------------------------------------------------------------

export function Spinner({ small }: { small?: boolean }) {
  const t = useT();
  return (
    <svg className={cx("spinner", small && "small")} viewBox="0 0 48 48" role="progressbar" aria-label={t("common.working")}>
      <circle cx="24" cy="24" r="20" />
    </svg>
  );
}

/**
 * A linear progress indicator: `value` (0 to 1) fills it; without one it runs indeterminate.
 * https://m3.material.io/components/progress-indicators
 */
export function LinearProgress({ value, label }: { value?: number; label: string }) {
  const determinate = value !== undefined;
  const pct = determinate ? Math.round(Math.min(1, Math.max(0, value)) * 100) : undefined;
  return (
    <div
      className={cx("linear-progress", !determinate && "indeterminate")}
      role="progressbar"
      aria-label={label}
      aria-valuemin={determinate ? 0 : undefined}
      aria-valuemax={determinate ? 100 : undefined}
      aria-valuenow={pct}
    >
      <div className="linear-progress-bar" style={determinate ? { width: `${pct}%` } : undefined} />
    </div>
  );
}

export function Snackbar({
  text,
  error,
  bottom,
  onDismiss,
}: {
  text: string;
  error?: boolean;
  bottom: string;
  onDismiss: () => void;
}) {
  const t = useT();
  return (
    <div className="snackbar body-medium" role={error ? "alert" : "status"} style={{ bottom }}>
      {error && (
        <span className="error-icon">
          <Icon name="error" small />
        </span>
      )}
      <span className="text selectable">{text}</span>
      <IconButton icon="close" label={t("common.dismiss")} onClick={onDismiss} />
    </div>
  );
}

/** The dialogs open now, the last on top: only that one takes Escape and keeps the focus. */
const openDialogs: symbol[] = [];

const FOCUSABLE = 'button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';

/**
 * Keyboard focus for a modal: moved into `ref` when it opens (unless something in it took it
 * already, like an autofocused field), kept in it with Tab, and given back when it closes.
 * Escape runs `onEscape` for the topmost one only.
 */
function useModalFocus(ref: { current: HTMLElement | null }, onEscape?: () => void) {
  const escape = useRef(onEscape);
  escape.current = onEscape;
  useEffect(() => {
    const me = Symbol();
    openDialogs.push(me);
    const before = document.activeElement as HTMLElement | null;
    const el = ref.current;
    if (el && !el.contains(document.activeElement)) el.focus();
    const onKey = (e: KeyboardEvent) => {
      if (openDialogs[openDialogs.length - 1] !== me || !ref.current) return;
      if (e.key === "Escape" && escape.current) {
        e.preventDefault();
        escape.current();
      } else if (e.key === "Tab") {
        const all = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((x) => x.offsetParent !== null);
        const first = all[0];
        const last = all[all.length - 1];
        if (!first || !last) return;
        const inside = ref.current.contains(document.activeElement);
        if (e.shiftKey && (document.activeElement === first || !inside)) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (document.activeElement === last || !inside)) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      openDialogs.splice(openDialogs.indexOf(me), 1);
      if (before?.isConnected) before.focus();
    };
  }, [ref]);
}

/**
 * A bottom sheet follows a finger dragging it down and closes when let go far or fast enough;
 * otherwise it springs back. The drag starts only when what is under the finger is scrolled to
 * its top, so scrolling the content up still works.
 */
function useSwipeDown(ref: { current: HTMLElement | null }, onDismiss?: () => void) {
  const dismiss = useRef(onDismiss);
  dismiss.current = onDismiss;
  const enabled = !!onDismiss;
  useEffect(() => {
    const el = ref.current;
    if (!el || !enabled) return;
    let startX = 0;
    let startY = 0;
    let startT = 0;
    let dy = 0;
    let allowed = false;
    let dragging = false;
    let closing = false;

    const scrolledAway = (target: EventTarget | null) => {
      for (let n = target as HTMLElement | null; n && n !== el; n = n.parentElement) {
        if (n.scrollTop > 0) return true;
      }
      return false;
    };
    const onStart = (e: TouchEvent) => {
      if (closing || e.touches.length !== 1) return;
      const p = e.touches[0]!;
      startX = p.clientX;
      startY = p.clientY;
      startT = e.timeStamp;
      dy = 0;
      dragging = false;
      allowed = !scrolledAway(e.target);
    };
    const onMove = (e: TouchEvent) => {
      if (!allowed || closing) return;
      const p = e.touches[0]!;
      const dx = p.clientX - startX;
      dy = p.clientY - startY;
      if (!dragging) {
        // Up first, or sideways: the content's scroll or a horizontal gesture, not ours.
        if (dy < 0 || Math.abs(dx) > Math.abs(dy)) {
          if (Math.abs(dy) > 8 || Math.abs(dx) > 8) allowed = false;
          return;
        }
        if (dy < 8) return;
        dragging = true;
        startY = p.clientY;
        startT = e.timeStamp;
        dy = 0;
        el.style.transition = "none";
      }
      if (e.cancelable) e.preventDefault();
      el.style.transform = `translateY(${Math.max(0, dy)}px)`;
    };
    const onEnd = (e: TouchEvent) => {
      if (!dragging) return;
      dragging = false;
      const velocity = dy / Math.max(1, e.timeStamp - startT); // px per ms
      const far = dy > Math.min(160, el.offsetHeight * 0.3);
      el.style.transition = "transform var(--md-medium) var(--md-easing-decelerate)";
      if (far || (velocity > 0.5 && dy > 24)) {
        closing = true;
        el.style.transform = "translateY(100%)";
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          dismiss.current?.();
        };
        el.addEventListener("transitionend", finish, { once: true });
        window.setTimeout(finish, 400);
      } else {
        el.style.transform = "";
      }
    };
    el.addEventListener("touchstart", onStart, { passive: true });
    el.addEventListener("touchmove", onMove, { passive: false });
    el.addEventListener("touchend", onEnd);
    el.addEventListener("touchcancel", onEnd);
    return () => {
      el.removeEventListener("touchstart", onStart);
      el.removeEventListener("touchmove", onMove);
      el.removeEventListener("touchend", onEnd);
      el.removeEventListener("touchcancel", onEnd);
    };
  }, [ref, enabled]);
}

/**
 * A dialog over a scrim. With `fullScreenWhenCompact` it becomes a full-screen dialog on
 * phones: a top bar with close, title and the confirming action. With `sheetWhenCompact` it
 * becomes a modal bottom sheet there instead, closed by a tap beside it, Escape or a swipe
 * down. Otherwise it is a basic dialog: headline,
 * scrolling content, then text-button actions. Empty `confirmText` / `dismissText` hide that
 * action. `destructive` colors the confirming action with the error role.
 */
export function Dialog({
  title,
  icon,
  confirmText,
  dismissText: dismissProp,
  confirmDisabled,
  destructive,
  fullScreenWhenCompact,
  sheetWhenCompact,
  wide,
  onConfirm,
  onDismiss,
  headerAction,
  children,
}: {
  title: string;
  icon?: IconName;
  /** A control on the right of the title, such as an icon button. */
  headerAction?: ReactNode;
  /** Wider on large windows, for long monospace text such as configs. */
  wide?: boolean;
  confirmText?: string;
  dismissText?: string;
  confirmDisabled?: boolean;
  destructive?: boolean;
  fullScreenWhenCompact?: boolean;
  sheetWhenCompact?: boolean;
  onConfirm?: () => void;
  onDismiss?: () => void;
  children: ReactNode;
}) {
  const t = useT();
  const dismissText = dismissProp ?? t("common.cancel");
  const titleId = useId();
  const hasActions = !!confirmText || !!dismissText;
  const ref = useRef<HTMLDivElement>(null);
  useBack(BackLevel.dialog, () => onDismiss?.());
  // A sheet closes with Escape too, even without a dismissing button.
  useModalFocus(ref, onDismiss && (dismissText || sheetWhenCompact) ? onDismiss : undefined);
  useSwipeDown(ref, sheetWhenCompact ? onDismiss : undefined);
  return (
    <div
      className={cx("scrim", fullScreenWhenCompact && "fullscreen-compact", sheetWhenCompact && "sheet-compact")}
      // A sheet closes with a tap beside it; a dialog that may hold typing doesn't.
      onClick={sheetWhenCompact && onDismiss ? (e) => e.target === e.currentTarget && onDismiss() : undefined}
    >
      <div ref={ref} className={cx("dialog", wide && "wide")} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1}>
        {sheetWhenCompact && <div className="dialog-handle" aria-hidden="true" />}
        {fullScreenWhenCompact && (
          <div className="dialog-fs-header">
            <IconButton icon="close" label={t("common.close")} onClick={onDismiss} />
            <span className="title-large">{title}</span>
            {confirmText && (
              <Button disabled={confirmDisabled} onClick={onConfirm}>
                {confirmText}
              </Button>
            )}
          </div>
        )}
        <div className={cx("dialog-header", icon && "centered")}>
          {icon && <Icon name={icon} />}
          {headerAction ? (
            <div className="dialog-title-row">
              <h2 id={titleId} className="headline-small">
                {title}
              </h2>
              {headerAction}
            </div>
          ) : (
            <h2 id={titleId} className="headline-small">
              {title}
            </h2>
          )}
        </div>
        <div className="dialog-body">{children}</div>
        {hasActions && (
          <div className="dialog-actions">
            {dismissText && <Button onClick={onDismiss}>{dismissText}</Button>}
            {confirmText && (
              <Button disabled={confirmDisabled} destructive={destructive} onClick={onConfirm}>
                {confirmText}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ---- hooks ----------------------------------------------------------------------------------

export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const update = () => setMatches(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, [query]);
  return matches;
}

/**
 * Window size classes (https://m3.material.io/foundations/layout/applying-layout): compact
 * windows get a navigation bar, medium and expanded ones a rail, large ones the expanded rail;
 * below 480px labelled actions become icon buttons.
 */
export function useLayout() {
  const wide = useMediaQuery("(min-width: 600px)");
  const large = useMediaQuery("(min-width: 1200px)");
  const narrow = !useMediaQuery("(min-width: 480px)");
  const navigation: NavigationKind = large ? "drawer" : wide ? "rail" : "bar";
  return { wide, narrow, navigation };
}
