import {
  useEffect,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import { Icon, type IconName } from "./icons";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

/* ---------------------------------- Card --------------------------------- */

export function Card({
  title,
  icon,
  subtitle,
  action,
  children,
  className,
  bodyClassName,
  noPad = false,
}: {
  title?: ReactNode;
  icon?: IconName;
  subtitle?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  noPad?: boolean;
}) {
  const hasHeader = Boolean(title || action);
  return (
    <section className={cx("card", className)}>
      {hasHeader && (
        <div className="card-head">
          <div className="min-w-0">
            {title && (
              <h2 className="card-title">
                {icon && (
                  <span className="card-title-icon">
                    <Icon name={icon} size={16} />
                  </span>
                )}
                <span className="truncate">{title}</span>
              </h2>
            )}
            {subtitle && <p className="card-subtitle">{subtitle}</p>}
          </div>
          {action && <div className="flex flex-none items-center gap-1.5">{action}</div>}
        </div>
      )}
      <div className={cx(noPad && "-m-0", bodyClassName)}>{children}</div>
    </section>
  );
}

/* --------------------------------- Button -------------------------------- */

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "success";
type ButtonSize = "md" | "sm" | "xs";

export function Button({
  variant = "secondary",
  size = "md",
  block = false,
  loading = false,
  icon,
  iconRight,
  className,
  children,
  disabled,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: ButtonSize;
  block?: boolean;
  loading?: boolean;
  icon?: IconName;
  iconRight?: IconName;
}) {
  const variantClass =
    variant === "primary"
      ? "btn-primary"
      : variant === "danger"
        ? "btn btn-danger"
        : variant === "ghost"
          ? "btn btn-ghost"
          : variant === "success"
            ? "btn"
            : "btn";
  const sizeClass = size === "sm" ? "btn-sm" : size === "xs" ? "btn-xs" : "";
  return (
    <button
      type="button"
      className={cx(
        variantClass,
        sizeClass,
        block && "btn-block",
        variant === "success" && "!border-[rgb(var(--ok)/0.4)] !bg-[rgb(var(--ok)/0.14)] !text-[rgb(var(--ok))] hover:!bg-[rgb(var(--ok)/0.22)]",
        className,
      )}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <span className="spinner" aria-hidden="true" /> : icon ? <Icon name={icon} size={size === "xs" ? 13 : 15} /> : null}
      {children}
      {iconRight && !loading && <Icon name={iconRight} size={14} />}
    </button>
  );
}

export function IconButton({
  icon,
  label,
  size = "md",
  variant = "secondary",
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  icon: IconName;
  label: string;
  size?: "md" | "sm";
  variant?: "secondary" | "ghost" | "danger";
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cx(
        "btn btn-icon",
        size === "sm" && "btn-sm",
        variant === "ghost" && "btn-ghost",
        variant === "danger" && "btn-danger",
        className,
      )}
      {...rest}
    >
      <Icon name={icon} size={size === "sm" ? 14 : 16} />
    </button>
  );
}

/* ---------------------------------- Badge -------------------------------- */

type Tone = "neutral" | "accent" | "ok" | "warn" | "danger" | "violet";

export function Badge({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={cx("badge", `badge-${tone}`, className)}>{children}</span>;
}

export function StatusDot({ tone = "neutral", pulse = false, className }: { tone?: Tone; pulse?: boolean; className?: string }) {
  const map: Record<Tone, string> = {
    neutral: "",
    accent: "dot-accent",
    ok: "dot-ok",
    warn: "dot-warn",
    danger: "dot-danger",
    violet: "dot-accent",
  };
  return <span aria-hidden="true" className={cx("dot", map[tone], pulse && "dot-pulse", className)} />;
}

/* --------------------------------- Switch -------------------------------- */

export function Switch({
  checked,
  onChange,
  disabled,
  label,
  labelledBy,
  describedBy,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label?: string;
  labelledBy?: string;
  describedBy?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={labelledBy ? undefined : label}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="switch"
    >
      <span className="switch-knob" aria-hidden="true" />
    </button>
  );
}

export function ToggleRow({
  title,
  subtitle,
  checked,
  onChange,
  disabled,
  icon,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  icon?: IconName;
}) {
  const id = useId();
  return (
    <div className="toggle-row">
      <div className="toggle-text">
        <span id={id} className="toggle-title flex items-center gap-2">
          {icon && <Icon name={icon} size={15} className="text-[rgb(var(--rs-accent))]" />}
          {title}
        </span>
        {subtitle && (
          <span id={`${id}-sub`} className="toggle-sub block">
            {subtitle}
          </span>
        )}
      </div>
      <Switch checked={checked} onChange={onChange} disabled={disabled} labelledBy={id} describedBy={subtitle ? `${id}-sub` : undefined} />
    </div>
  );
}

/* --------------------------------- Field --------------------------------- */

export function Field({
  label,
  htmlFor,
  hint,
  error,
  children,
  className,
}: {
  label?: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  error?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const autoId = useId();
  const id = htmlFor ?? autoId;
  return (
    <div className={cx("field", className)}>
      {label && (
        <label htmlFor={id} className="field-label">
          {label}
        </label>
      )}
      {children}
      {hint && !error && <span className="field-hint">{hint}</span>}
      {error && <span className="field-error">{error}</span>}
    </div>
  );
}

/* -------------------------------- Segmented ------------------------------ */

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  className,
}: {
  options: { value: T; label: ReactNode; title?: string }[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div className={cx("segmented", className)} role="group" aria-label={ariaLabel}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          title={opt.title}
          aria-pressed={value === opt.value}
          onClick={() => onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

/* --------------------------------- Metric -------------------------------- */

export function Metric({
  label,
  value,
  sub,
  accent = false,
  tone,
}: {
  label: ReactNode;
  value: ReactNode;
  sub?: ReactNode;
  accent?: boolean;
  tone?: "ok" | "warn" | "danger";
}) {
  const valueTone = tone === "ok" ? "t-ok" : tone === "warn" ? "t-warn" : tone === "danger" ? "t-danger" : "";
  return (
    <div className="metric">
      <span className="metric-label">{label}</span>
      <span className={cx("metric-value", accent && "is-accent", valueTone)}>{value}</span>
      {sub && <span className="metric-sub">{sub}</span>}
    </div>
  );
}

/* --------------------------------- Spinner ------------------------------- */

export function Spinner({ large = false, className }: { large?: boolean; className?: string }) {
  return <span className={cx(large ? "spinner spinner-lg" : "spinner", className)} aria-hidden="true" />;
}

/* -------------------------------- EmptyState ----------------------------- */

export function EmptyState({
  icon = "info",
  title,
  body,
  action,
  className,
}: {
  icon?: IconName;
  title: ReactNode;
  body?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("empty-state", className)}>
      <div className="empty-icon">
        <Icon name={icon} size={24} />
      </div>
      <p className="empty-title">{title}</p>
      {body && <p className="empty-body">{body}</p>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  );
}

/* ---------------------------------- Modal -------------------------------- */

export function Modal({
  title,
  onClose,
  children,
  footer,
  width = 460,
  icon,
}: {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  icon?: IconName;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    previousFocus.current = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    const focusables = () =>
      Array.from(
        panel?.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      );
    // Move focus into the dialog.
    const initial = panel?.querySelector<HTMLElement>("[data-autofocus]") ?? focusables()[0];
    initial?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
        return;
      }
      if (e.key === "Tab" && panel) {
        const items = focusables();
        if (items.length === 0) {
          e.preventDefault();
          return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        const active = document.activeElement;
        if (e.shiftKey && (active === first || !panel.contains(active))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && active === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKeyDown, true);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      document.body.style.overflow = prevOverflow;
      previousFocus.current?.focus?.();
    };
  }, [onClose]);

  return (
    <div
      className="modal-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        style={{ maxWidth: width }}
      >
        <div className="modal-head">
          <h2 id={titleId} className="modal-title flex min-w-0 items-center gap-2">
            {icon && (
              <span className="text-[rgb(var(--rs-accent))]">
                <Icon name={icon} size={18} />
              </span>
            )}
            <span className="truncate">{title}</span>
          </h2>
          <IconButton icon="close" label="Закрыть" size="sm" variant="ghost" onClick={onClose} />
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

/* ------------------------------ Status helpers --------------------------- */

export type HealthTone = "ok" | "warn" | "danger" | "neutral";

export function healthTone(status: string): HealthTone {
  if (status === "GREEN") return "ok";
  if (status === "YELLOW") return "warn";
  if (status === "RED") return "danger";
  return "neutral";
}

export function formatLatency(ms: number): string {
  return ms >= 0 ? `${ms} мс` : "недост.";
}
