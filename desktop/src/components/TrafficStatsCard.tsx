import type { DailyTraffic } from "../types";
import { formatBytes } from "../utils";
import { Button } from "./ui";
import { Icon } from "./icons";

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
    <section className="card" aria-label="Локальная статистика трафика">
      <div className="card-head">
        <div>
          <h2 className="card-title">
            <span className="card-title-icon">
              <Icon name="activity" size={16} />
            </span>
            Трафик за 7 дней
          </h2>
          <p className="card-subtitle">Хранится только локально</p>
        </div>
        <Button size="xs" variant="ghost" icon="trash" onClick={onReset}>
          Сброс
        </Button>
      </div>

      <div className="mb-3 grid grid-cols-3 gap-2">
        <div className="metric">
          <span className="metric-label">Отдача</span>
          <span className="metric-value !text-[14px] t-ok">↑ {formatBytes(totalUp)}</span>
        </div>
        <div className="metric">
          <span className="metric-label">Загрузка</span>
          <span className="metric-value !text-[14px] t-accent">↓ {formatBytes(totalDown)}</span>
        </div>
        <div className="metric">
          <span className="metric-label">Всего</span>
          <span className="metric-value !text-[14px]">{formatBytes(totalUp + totalDown)}</span>
        </div>
      </div>

      {recent.length === 0 ? (
        <p className="rounded-xl border border-dashed border-[rgb(var(--rs-border-strong))] px-3 py-4 text-center text-[11.5px] text-[rgb(var(--rs-muted))]">
          Статистика копится локально во время работы туннеля.
        </p>
      ) : (
        <div>
          <div className="flex h-[88px] items-end gap-1.5 rounded-xl border border-[rgb(var(--rs-border)/0.7)] bg-[rgb(var(--rs-elevated)/0.4)] p-2.5">
            {recent.map((day) => {
              const total = day.upload_bytes + day.download_bytes;
              const downH = Math.max(3, Math.round((day.download_bytes / maxTotal) * 64));
              const upH = Math.max(2, Math.round((day.upload_bytes / maxTotal) * 64));
              return (
                <div
                  key={day.date}
                  className="group flex h-full flex-1 flex-col items-center justify-end gap-[2px]"
                  title={`${day.date}: ↑ ${formatBytes(day.upload_bytes)} · ↓ ${formatBytes(day.download_bytes)}`}
                >
                  <div
                    className="w-full max-w-[22px] rounded-t-[4px] bg-[rgb(var(--ok)/0.85)] transition-all group-hover:bg-[rgb(var(--ok))]"
                    style={{ height: `${Math.min(26, upH)}px` }}
                  />
                  <div
                    className="w-full max-w-[22px] rounded-b-[4px] rounded-t-[2px] bg-[rgb(var(--rs-accent)/0.85)] transition-all group-hover:bg-[rgb(var(--rs-accent))]"
                    style={{ height: `${Math.min(46, downH)}px` }}
                  />
                </div>
              );
            })}
          </div>
          <div className="mt-1.5 flex gap-1.5">
            {recent.map((day) => (
              <span key={day.date} className="tnum flex-1 text-center text-[9px] text-[rgb(var(--rs-muted))]">
                {day.date.slice(5)}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
