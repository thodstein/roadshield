import type { SpeedPoint } from "../types";

const W = 300;
const H = 52;
const PAD = 4;

export function SpeedSparkline({ samples }: { samples: SpeedPoint[] }) {
  if (samples.length < 2) {
    return (
      <div className="chart-frame flex h-[52px] w-full items-center justify-center text-[10.5px] text-[rgb(var(--rs-muted))]">
        <span className="flex items-center gap-2">
          <span className="spinner" aria-hidden="true" />
          Сбор телеметрии скорости…
        </span>
      </div>
    );
  }
  const maxVal = Math.max(1024, ...samples.flatMap((s) => [s.up, s.down]));
  const stepX = (W - PAD * 2) / Math.max(1, samples.length - 1);
  const toY = (v: number) => H - PAD - (v / maxVal) * (H - PAD * 2);
  const downPts = samples.map((s, i) => `${(PAD + i * stepX).toFixed(1)},${toY(s.down).toFixed(1)}`);
  const upPts = samples.map((s, i) => `${(PAD + i * stepX).toFixed(1)},${toY(s.up).toFixed(1)}`);
  const line = (pts: string[]) => pts.join(" ");
  const areaPts = `${PAD},${H - PAD} ${line(downPts)} ${(PAD + (samples.length - 1) * stepX).toFixed(1)},${H - PAD}`;
  const lastDown = samples[samples.length - 1]?.down ?? 0;
  const lastX = PAD + (samples.length - 1) * stepX;

  return (
    <div className="chart-frame">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="block h-[52px] w-full"
        preserveAspectRatio="none"
        role="img"
        aria-label="График скорости загрузки и отдачи"
      >
        <defs>
          <linearGradient id="rs-spark-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="rgb(var(--rs-accent))" stopOpacity="0.28" />
            <stop offset="100%" stopColor="rgb(var(--rs-accent))" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        {[0.25, 0.5, 0.75].map((g) => (
          <line
            key={g}
            x1={PAD}
            x2={W - PAD}
            y1={PAD + g * (H - PAD * 2)}
            y2={PAD + g * (H - PAD * 2)}
            stroke="rgb(var(--rs-border))"
            strokeWidth="1"
            strokeDasharray="2 4"
            vectorEffect="non-scaling-stroke"
          />
        ))}
        <polygon points={areaPts} fill="url(#rs-spark-fill)" />
        <polyline
          points={line(downPts)}
          fill="none"
          stroke="rgb(var(--rs-accent))"
          strokeWidth="1.9"
          strokeLinejoin="round"
          strokeLinecap="round"
          vectorEffect="non-scaling-stroke"
        />
        <polyline
          points={line(upPts)}
          fill="none"
          stroke="rgb(var(--ok))"
          strokeWidth="1.5"
          strokeDasharray="4 3"
          strokeLinejoin="round"
          strokeLinecap="round"
          vectorEffect="non-scaling-stroke"
        />
        <circle
          cx={lastX}
          cy={toY(lastDown)}
          r="2.6"
          fill="rgb(var(--rs-accent))"
          vectorEffect="non-scaling-stroke"
        />
      </svg>
    </div>
  );
}
