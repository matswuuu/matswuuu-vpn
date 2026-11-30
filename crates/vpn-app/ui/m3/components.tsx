// Material Design 3 components: buttons, cards, lists, fields, selection controls,
// navigation, app bars, dialogs, snackbars and progress. Styles are in m3.css.
import {
  useEffect,
  useId,
  useState,
  type CSSProperties,
  type ReactNode,
  type UIEventHandler,
} from "react";
import { Icons, type IconName } from "./icons";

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

function Tag({ children }: { children: ReactNode }) {
  return <span className="tag label-medium">{children}</span>;
}

export function Hint({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cx("body-medium pre-line", className)}>{children}</p>;
}

export function SectionTitle({ children }: { children: ReactNode }) {
  return <h3 className="title-medium">{children}</h3>;
}

/** Icon and text shown when a list is empty. */
export function EmptyState({ icon = "info", children }: { icon?: IconName; children: ReactNode }) {
  return (
    <div className="empty-state">
      <Icon name={icon} />
      <p className="body-medium">{children}</p>
    </div>
  );
}

export function FormError({ children }: { children: ReactNode }) {
  return (
    <div className="form-error body-medium" role="alert">
      {children}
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
  selected,
  onSelect,
  label,
}: {
  options: string[];
  selected: number;
  onSelect: (i: number) => void;
  label: string;
}) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map((option, i) => (
        <button
          key={option}
          type="button"
          role="radio"
          aria-checked={i === selected}
          className="segment state-layer"
          onClick={() => onSelect(i)}
        >
          {i === selected && <Icon name="check" small />}
          <span>{option}</span>
        </button>
      ))}
    </div>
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
  tags?: string[];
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
          {tags.map((t) => (
            <Tag key={t}>{t}</Tag>
          ))}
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

// ---- fields ---------------------------------------------------------------------------------

function Supporting({ id, children }: { id: string; children?: ReactNode }) {
  if (!children) return null;
  return (
    <div id={id} className="field-support body-small pre-line">
      {children}
    </div>
  );
}

function Outline({ label }: { label?: string }) {
  return (
    <fieldset aria-hidden="true" className={label ? undefined : "no-label"}>
      {label && <legend>{label}</legend>}
    </fieldset>
  );
}

interface FieldProps {
  label?: string;
  hint?: ReactNode;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
}

/** Outlined text field. */
export function TextField({
  label,
  hint,
  value,
  onChange,
  placeholder,
  disabled,
  type = "text",
  inputMode,
  autoFocus,
  onEnter,
}: FieldProps & {
  type?: "text" | "password" | "url";
  inputMode?: "numeric" | "url" | "text";
  autoFocus?: boolean;
  onEnter?: () => void;
}) {
  const id = useId();
  return (
    <div className={cx("field", disabled && "disabled")}>
      <div className="field-box">
        <input
          id={id}
          type={type}
          inputMode={inputMode}
          value={value}
          placeholder={placeholder}
          disabled={disabled}
          autoFocus={autoFocus}
          aria-label={label}
          aria-describedby={hint ? `${id}-hint` : undefined}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={onEnter ? (e) => e.key === "Enter" && onEnter() : undefined}
        />
        <Outline label={label} />
      </div>
      <Supporting id={`${id}-hint`}>{hint}</Supporting>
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
  rows = 5,
  mono,
  code,
  readOnly,
}: Omit<FieldProps, "onChange"> & {
  onChange?: (value: string) => void;
  rows?: number;
  mono?: boolean;
  code?: boolean;
  readOnly?: boolean;
}) {
  const id = useId();
  return (
    <div className={cx("field", disabled && "disabled")}>
      <div className="field-box">
        <textarea
          id={id}
          className={cx((mono || code) && "mono", code && "no-wrap")}
          value={value}
          rows={rows}
          placeholder={placeholder}
          disabled={disabled}
          readOnly={readOnly}
          aria-label={label}
          aria-describedby={hint ? `${id}-hint` : undefined}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          onChange={(e) => onChange?.(e.target.value)}
        />
        <Outline label={label} />
      </div>
      <Supporting id={`${id}-hint`}>{hint}</Supporting>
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
}: Omit<FieldProps, "placeholder" | "value" | "onChange"> & {
  value: V;
  onChange: (value: V) => void;
  options: readonly (Choice<V> | V)[];
}) {
  const id = useId();
  const choices = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o));
  const empty = choices.length === 0;
  return (
    <div className={cx("field", (disabled || empty) && "disabled")}>
      <div className="field-box">
        <select
          id={id}
          value={empty ? "" : value}
          disabled={disabled || empty}
          aria-label={label}
          aria-describedby={hint ? `${id}-hint` : undefined}
          onChange={(e) => onChange(e.target.value as V)}
        >
          {empty && <option value="">—</option>}
          {choices.map((c) => (
            <option key={c.value} value={c.value}>
              {c.label}
            </option>
          ))}
        </select>
        <span className="trailing">
          <Icon name="expandMore" />
        </span>
        <Outline label={label} />
      </div>
      <Supporting id={`${id}-hint`}>{hint}</Supporting>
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
}

/** Navigation rail for medium and expanded windows, navigation bar for compact ones. */
export function Navigation<P extends string>({
  destinations,
  current,
  onNavigate,
  rail,
}: {
  destinations: Destination<P>[];
  current: P;
  onNavigate: (page: P) => void;
  rail: boolean;
}) {
  return (
    <nav className={rail ? "nav-rail" : "nav-bar"} role="tablist" aria-orientation={rail ? "vertical" : "horizontal"}>
      {destinations.map((d) => {
        const active = d.page === current;
        return (
          <button
            key={d.page}
            type="button"
            role="tab"
            className="nav-item"
            aria-selected={active}
            onClick={() => onNavigate(d.page)}
          >
            <span className="nav-indicator">
              <Icon name={active ? d.activeIcon : d.icon} />
            </span>
            <span className="label-medium">{d.label}</span>
          </button>
        );
      })}
    </nav>
  );
}

/**
 * A screen: top app bar over a scrolling, width-capped column, and an optional extended FAB
 * for the screen's main action. Without children it is just the bar (a page that needs a
 * server, while none is open).
 */
export function Page({
  title,
  hidden,
  fab,
  children,
}: {
  title: string;
  hidden?: boolean;
  fab?: ReactNode;
  children?: ReactNode;
}) {
  const [scrolled, setScrolled] = useState(false);
  const onScroll: UIEventHandler<HTMLDivElement> = (e) =>
    setScrolled(e.currentTarget.scrollTop > 0);
  return (
    <main className={cx("page", fab != null && "has-fab")} hidden={hidden} aria-label={title}>
      <header className={cx("top-app-bar", scrolled && "scrolled")}>
        <h1 className="title-large">{title}</h1>
      </header>
      <div className="page-scroll" onScroll={onScroll}>
        <div className="page-content">{children}</div>
      </div>
      {fab}
    </main>
  );
}

// ---- feedback -------------------------------------------------------------------------------

export function Spinner() {
  return (
    <svg className="spinner" viewBox="0 0 48 48" role="progressbar" aria-label="Working">
      <circle cx="24" cy="24" r="20" />
    </svg>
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
  return (
    <div className="snackbar body-medium" role={error ? "alert" : "status"} style={{ bottom }}>
      {error && (
        <span className="error-icon">
          <Icon name="error" small />
        </span>
      )}
      <span className="text selectable">{text}</span>
      <IconButton icon="close" label="Dismiss" onClick={onDismiss} />
    </div>
  );
}

/**
 * A dialog over a scrim. With `fullScreenWhenCompact` it becomes a full-screen dialog on
 * phones: a top bar with close, title and the confirming action. Otherwise it is a basic
 * dialog: headline, scrolling content, then text-button actions. Empty `confirmText` /
 * `dismissText` hide that action.
 */
export function Dialog({
  title,
  icon,
  confirmText,
  dismissText = "Cancel",
  confirmDisabled,
  fullScreenWhenCompact,
  onConfirm,
  onDismiss,
  children,
}: {
  title: string;
  icon?: IconName;
  confirmText?: string;
  dismissText?: string;
  confirmDisabled?: boolean;
  fullScreenWhenCompact?: boolean;
  onConfirm?: () => void;
  onDismiss?: () => void;
  children: ReactNode;
}) {
  const titleId = useId();
  const hasActions = !!confirmText || !!dismissText;
  useEffect(() => {
    if (!onDismiss || !dismissText) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onDismiss();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onDismiss, dismissText]);
  return (
    <div className={cx("scrim", fullScreenWhenCompact && "fullscreen-compact")}>
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        {fullScreenWhenCompact && (
          <div className="dialog-fs-header">
            <IconButton icon="close" label="Close" onClick={onDismiss} />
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
          <h2 id={titleId} className="headline-small">
            {title}
          </h2>
        </div>
        <div className="dialog-body">{children}</div>
        {hasActions && (
          <div className="dialog-actions">
            {dismissText && <Button onClick={onDismiss}>{dismissText}</Button>}
            {confirmText && (
              <Button disabled={confirmDisabled} onClick={onConfirm}>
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

function useMediaQuery(query: string): boolean {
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
 * Window size classes (https://m3.material.io/foundations/layout/applying-layout): medium and
 * expanded windows get a navigation rail; below 480px labelled actions become icon buttons.
 */
export function useLayout() {
  const wide = useMediaQuery("(min-width: 600px)");
  const narrow = !useMediaQuery("(min-width: 480px)");
  return { wide, narrow };
}
