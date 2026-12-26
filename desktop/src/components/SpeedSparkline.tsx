import type { SpeedPoint } from "../types";

export function SpeedSparkline({ samples }: { samples: SpeedPoint[] }) {
  const width = 260;
  const height = 42;
  const pad = 3;
  if (samples.length < 2) {
    return (
      <div className="flex h-[42px] w-full items-center justify-center rounded-lg border border-rs-border/50 bg-rs-elevated/30 text-[9px] text-rs-muted">
        Сбор телеметрии скорости…
      </div>
    );
  }
  const maxVal = Math.max(1024, ...samples.flatMap((s) => [s.up, s.down]));
  const stepX = (width - pad * 2) / Math.max(1, samples.length - 1);
  const toY = (v: number) => height - pad - (v / maxVal) * (height - pad * 2);
  const downPoints = samples.map((s, i) => `${(pad + i * stepX).toFixed(1)},${toY(s.down).toFixed(1)}`).join(" ");
  const upPoints = samples.map((s, i) => `${(pad + i * stepX).toFixed(1)},${toY(s.up).toFixed(1)}`).join(" ");
  const areaPoints = `${pad},${height - pad} ${downPoints} ${(pad + (samples.length - 1) * stepX).toFixed(1)},${height - pad}`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="h-[42px] w-full rounded-lg border border-rs-border/50 bg-rs-elevated/30"
      preserveAspectRatio="none"
    >
      <polygon points={areaPoints} fill="rgb(var(--rs-accent) / 0.16)" />
      <polyline points={downPoints} fill="none" stroke="rgb(var(--rs-accent))" strokeWidth="1.8" strokeLinejoin="round" />
      <polyline points={upPoints} fill="none" stroke="#10b981" strokeWidth="1.4" strokeDasharray="3 2" strokeLinejoin="round" />
    </svg>
  );
}
