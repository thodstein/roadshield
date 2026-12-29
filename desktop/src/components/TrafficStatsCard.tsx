import type { DailyTraffic } from "../types";
import { formatBytes } from "../utils";

export function TrafficStatsCard({
  stats,
  onReset,
}: {
  stats: DailyTraffic[];
  onReset: () => void;
}) {
  const recent = stats.slice(-7);
  const totalUp = recent.reduce((acc, s) => acc + s.upload_bytes, 0);
  const totalDown = recent.reduce((acc, s) => acc + s.download_bytes, 0);
  const maxTotal = Math.max(1024, ...recent.map((s) => s.upload_bytes + s.download_bytes));

  return (
    <section className="rs-card space-y-2">
      <div className="flex items-center justify-between">
        <h2 className="text-xs font-semibold text-rs-text">Локальный трафик (7 дн.)</h2>
        <button type="button" onClick={onReset} className="rs-btn py-0.5 text-[9px]">
          Сброс
        </button>
      </div>
      <div className="flex justify-between font-mono text-[10px]">
        <span className="text-rs-green">↑ {formatBytes(totalUp)}</span>
        <span className="text-rs-accent">↓ {formatBytes(totalDown)}</span>
        <span className="text-rs-muted">Всего: {formatBytes(totalUp + totalDown)}</span>
      </div>
      {recent.length === 0 ? (
        <p className="text-[10px] text-rs-muted">Статистика копится локально во время работы туннеля.</p>
      ) : (
        <div className="space-y-1">
          <div className="flex h-16 items-end gap-1 rounded-lg border border-rs-border/50 bg-rs-elevated/30 p-1.5">
            {recent.map((day) => {
              const downH = Math.max(3, Math.round((day.download_bytes / maxTotal) * 44));
              const upH = Math.max(2, Math.round((day.upload_bytes / maxTotal) * 44));
              return (
                <div key={day.date} className="flex flex-1 flex-col items-center justify-end gap-0.5" title={`${day.date}: ↑${formatBytes(day.upload_bytes)} ↓${formatBytes(day.download_bytes)}`}>
                  <div className="w-full rounded-t bg-rs-green/80" style={{ height: `${Math.min(22, upH)}px` }} />
                  <div className="w-full rounded-b bg-rs-accent/85" style={{ height: `${Math.min(34, downH)}px` }} />
                </div>
              );
            })}
          </div>
          <div className="flex justify-between text-[8px] font-mono text-rs-muted">
            {recent.map((day) => (
              <span key={day.date} className="flex-1 text-center">{day.date.slice(5)}</span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
