import type { ToastItem } from "../types";
import { Icon, type IconName } from "./icons";

const TOAST_ICON: Record<ToastItem["kind"], IconName> = {
  success: "check-circle",
  error: "x-circle",
  info: "info",
};

const TOAST_COLOR: Record<ToastItem["kind"], string> = {
  success: "text-[rgb(var(--ok))]",
  error: "text-[rgb(var(--danger))]",
  info: "text-[rgb(var(--rs-accent))]",
};

export function ToastStack({
  items,
  onDismiss,
}: {
  items: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  if (items.length === 0) return null;
  return (
    <div className="toast-stack" role="region" aria-label="Уведомления" aria-live="polite">
      {items.map((toast) => (
        <div key={toast.id} className="toast" role={toast.kind === "error" ? "alert" : "status"}>
          <span className={`toast-icon ${TOAST_COLOR[toast.kind]}`}>
            <Icon name={TOAST_ICON[toast.kind]} size={17} />
          </span>
          <p className="toast-msg">{toast.text}</p>
          <button
            type="button"
            onClick={() => onDismiss(toast.id)}
            className="toast-close"
            aria-label="Закрыть уведомление"
          >
            <Icon name="close" size={13} />
          </button>
        </div>
      ))}
    </div>
  );
}
