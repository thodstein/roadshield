import type { ToastItem } from "../types";

export function ToastStack({
  items,
  onDismiss,
}: {
  items: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  if (items.length === 0) return null;
  return (
    <div className="pointer-events-none fixed bottom-3 left-3 right-3 z-50 flex flex-col gap-1.5">
      {items.map((toast) => {
        const tone =
          toast.kind === "error"
            ? "border-rs-red/50 bg-rose-950/90 text-rose-100"
            : toast.kind === "success"
              ? "border-rs-green/50 bg-emerald-950/90 text-emerald-100"
              : "border-rs-accent/40 bg-rs-surface/95 text-rs-text";
        return (
          <div
            key={toast.id}
            className={`pointer-events-auto flex items-center gap-2 rounded-xl border px-3 py-2 text-[11px] shadow-lg backdrop-blur ${tone}`}
          >
            <span className="flex-1 break-words">{toast.text}</span>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="text-[10px] opacity-70 hover:opacity-100"
            >
              ✕
            </button>
          </div>
        );
      })}
    </div>
  );
}
