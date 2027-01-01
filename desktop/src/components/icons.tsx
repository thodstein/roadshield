import type { SVGProps } from "react";

/**
 * RoadShield Signal v3 — compact stroke icon set.
 * Decorative by default: callers that need a label render aria-label on a
 * parent button; the svg itself is aria-hidden.
 */
export type IconName =
  | "home"
  | "server"
  | "route"
  | "mesh"
  | "settings"
  | "power"
  | "shield"
  | "shield-check"
  | "activity"
  | "search"
  | "plus"
  | "close"
  | "refresh"
  | "copy"
  | "qr"
  | "pin"
  | "pin-off"
  | "trash"
  | "chevron-down"
  | "chevron-right"
  | "sun"
  | "moon"
  | "alert"
  | "check"
  | "check-circle"
  | "x-circle"
  | "external"
  | "key"
  | "wifi"
  | "globe"
  | "bolt"
  | "gauge"
  | "link"
  | "unlink"
  | "download"
  | "upload"
  | "eye"
  | "eye-off"
  | "clipboard"
  | "terminal"
  | "network"
  | "lock"
  | "sparkles"
  | "arrow-right"
  | "arrow-up-right"
  | "filter"
  | "play"
  | "stop"
  | "info"
  | "clock"
  | "database"
  | "smartphone"
  | "laptop"
  | "wand"
  | "star"
  | "star-outline";

const PATHS: Record<IconName, React.ReactNode> = {
  home: (
    <>
      <path d="M3 10.5 12 3l9 7.5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M9.5 21v-6h5v6" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  server: (
    <>
      <rect x="3" y="4" width="18" height="7" rx="2" />
      <rect x="3" y="13" width="18" height="7" rx="2" />
      <path d="M7 7.5h.01M7 16.5h.01" strokeLinecap="round" />
      <path d="M11 7.5h6M11 16.5h6" strokeLinecap="round" />
    </>
  ),
  route: (
    <>
      <circle cx="6" cy="19" r="2.4" />
      <circle cx="18" cy="5" r="2.4" />
      <path d="M8.4 19H15a3.5 3.5 0 0 0 0-7H9a3.5 3.5 0 0 1 0-7h6.6" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  mesh: (
    <>
      <circle cx="5" cy="6" r="2.3" />
      <circle cx="19" cy="6" r="2.3" />
      <circle cx="12" cy="18" r="2.3" />
      <path d="M7.1 7.3 10.7 16M16.9 7.3 13.3 16M7.3 6h9.4" strokeLinecap="round" />
    </>
  ),
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1.03 1.56V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1.11-1.56 1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.7 1.7 0 0 0 .34-1.87 1.7 1.7 0 0 0-1.56-1.03H3a2 2 0 1 1 0-4h.09a1.7 1.7 0 0 0 1.56-1.11 1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.7 1.7 0 0 0 1.87.34H9a1.7 1.7 0 0 0 1-1.56V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1.03 1.56 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.7 1.7 0 0 0-.34 1.87V9a1.7 1.7 0 0 0 1.56 1H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1z" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  power: (
    <>
      <path d="M12 3v9" strokeLinecap="round" />
      <path d="M6.8 6.8a8 8 0 1 0 10.4 0" strokeLinecap="round" />
    </>
  ),
  shield: (
    <>
      <path d="M12 2.5 4.5 5.5v6c0 4.7 3.2 9 7.5 10.2 4.3-1.2 7.5-5.5 7.5-10.2v-6L12 2.5z" strokeLinejoin="round" />
    </>
  ),
  "shield-check": (
    <>
      <path d="M12 2.5 4.5 5.5v6c0 4.7 3.2 9 7.5 10.2 4.3-1.2 7.5-5.5 7.5-10.2v-6L12 2.5z" strokeLinejoin="round" />
      <path d="m9 11.8 2.1 2.1L15.2 10" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  activity: <path d="M3 12h4l2.5-7 5 14L17 12h4" strokeLinecap="round" strokeLinejoin="round" />,
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.2-3.2" strokeLinecap="round" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" strokeLinecap="round" />,
  close: <path d="M18 6 6 18M6 6l12 12" strokeLinecap="round" />,
  refresh: (
    <>
      <path d="M21 12a9 9 0 1 1-2.64-6.36" strokeLinecap="round" />
      <path d="M21 3v6h-6" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  copy: (
    <>
      <rect x="9" y="9" width="11" height="11" rx="2.5" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" strokeLinecap="round" />
    </>
  ),
  qr: (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <path d="M14 14h3v3M21 14v.01M14 21h.01M17 21h4v-4" strokeLinecap="round" />
    </>
  ),
  pin: (
    <path d="M12 17v5M9 3h6l-1 7 3 3v2H7v-2l3-3-1-7z" strokeLinecap="round" strokeLinejoin="round" />
  ),
  "pin-off": (
    <>
      <path d="M9 3h6l-1 7 3 3M7 13h10M12 17v5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="m3 3 18 18" strokeLinecap="round" />
    </>
  ),
  trash: (
    <>
      <path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M10 11v6M14 11v6" strokeLinecap="round" />
    </>
  ),
  "chevron-down": <path d="m6 9 6 6 6-6" strokeLinecap="round" strokeLinejoin="round" />,
  "chevron-right": <path d="m9 6 6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />,
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" strokeLinecap="round" />
    </>
  ),
  moon: <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" strokeLinecap="round" strokeLinejoin="round" />,
  alert: (
    <>
      <path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" strokeLinejoin="round" />
      <path d="M12 9v4M12 17h.01" strokeLinecap="round" />
    </>
  ),
  check: <path d="M20 6 9 17l-5-5" strokeLinecap="round" strokeLinejoin="round" />,
  "check-circle": (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="m8.5 12 2.4 2.4 4.6-4.8" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  "x-circle": (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="m15 9-6 6M9 9l6 6" strokeLinecap="round" />
    </>
  ),
  external: (
    <>
      <path d="M15 3h6v6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M10 14 21 3" strokeLinecap="round" />
      <path d="M21 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5" strokeLinecap="round" />
    </>
  ),
  key: (
    <>
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="m10.7 12.3 9.3-9.3M16 5l3 3M14 7l3 3" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  wifi: (
    <>
      <path d="M2 8.5a16 16 0 0 1 20 0M5 12a11 11 0 0 1 14 0M8.5 15.5a6 6 0 0 1 7 0" strokeLinecap="round" />
      <path d="M12 19.5h.01" strokeLinecap="round" strokeWidth={2.6} />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18" />
    </>
  ),
  bolt: <path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z" strokeLinejoin="round" />,
  gauge: (
    <>
      <path d="M12 14l4-4" strokeLinecap="round" />
      <path d="M3.5 18a9 9 0 1 1 17 0" strokeLinecap="round" />
      <circle cx="12" cy="14" r="1.4" />
    </>
  ),
  link: (
    <>
      <path d="M10 13a5 5 0 0 0 7.1.1l2.8-2.8a5 5 0 0 0-7.1-7.1L11.4 4.6" strokeLinecap="round" />
      <path d="M14 11a5 5 0 0 0-7.1-.1l-2.8 2.8a5 5 0 0 0 7.1 7.1l1.4-1.4" strokeLinecap="round" />
    </>
  ),
  unlink: (
    <>
      <path d="M18.8 13.2 16 16a5 5 0 0 1-7.1 0M5.2 10.8 8 8a5 5 0 0 1 7.1 0" strokeLinecap="round" />
      <path d="m2 2 20 20M9 9l6 6" strokeLinecap="round" />
    </>
  ),
  download: (
    <>
      <path d="M12 3v12M7 10l5 5 5-5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M4 21h16" strokeLinecap="round" />
    </>
  ),
  upload: (
    <>
      <path d="M12 21V9M7 14l5-5 5 5" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M4 3h16" strokeLinecap="round" />
    </>
  ),
  eye: (
    <>
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z" strokeLinejoin="round" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  "eye-off": (
    <>
      <path d="M9.9 4.2A10.9 10.9 0 0 1 12 4c6.5 0 10 8 10 8a18 18 0 0 1-2.2 3.3M6.6 6.6A17.6 17.6 0 0 0 2 12s3.5 8 10 8a10.8 10.8 0 0 0 5.4-1.4" strokeLinecap="round" />
      <path d="m2 2 20 20M9.9 9.9a3 3 0 0 0 4.2 4.2" strokeLinecap="round" />
    </>
  ),
  clipboard: (
    <>
      <rect x="8" y="3" width="8" height="4" rx="1" />
      <path d="M8 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2" strokeLinecap="round" />
    </>
  ),
  terminal: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="m7 9 3 3-3 3M13 15h4" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  network: (
    <>
      <rect x="9" y="3" width="6" height="5" rx="1.5" />
      <rect x="2.5" y="16" width="6" height="5" rx="1.5" />
      <rect x="15.5" y="16" width="6" height="5" rx="1.5" />
      <path d="M12 8v4M5.5 16v-2a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v2M12 12v4" strokeLinecap="round" />
    </>
  ),
  lock: (
    <>
      <rect x="4.5" y="10.5" width="15" height="10" rx="2.5" />
      <path d="M8 10.5V7a4 4 0 0 1 8 0v3.5" strokeLinecap="round" />
      <path d="M12 14.5v2.5" strokeLinecap="round" />
    </>
  ),
  sparkles: (
    <>
      <path d="M12 3l1.8 4.7L18.5 9.5 13.8 11.3 12 16l-1.8-4.7L5.5 9.5l4.7-1.8L12 3z" strokeLinejoin="round" />
      <path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15z" strokeLinejoin="round" />
    </>
  ),
  "arrow-right": <path d="M5 12h14M13 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />,
  "arrow-up-right": <path d="M7 17 17 7M8 7h9v9" strokeLinecap="round" strokeLinejoin="round" />,
  filter: <path d="M3 5h18l-7 8v6l-4-2v-4L3 5z" strokeLinejoin="round" />,
  play: <path d="M7 4.5v15l13-7.5-13-7.5z" strokeLinejoin="round" />,
  stop: <rect x="6" y="6" width="12" height="12" rx="2.5" />,
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5M12 7.5h.01" strokeLinecap="round" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3.5 2" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  database: (
    <>
      <ellipse cx="12" cy="5" rx="8" ry="3" />
      <path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6" strokeLinecap="round" />
    </>
  ),
  smartphone: (
    <>
      <rect x="6" y="2.5" width="12" height="19" rx="2.5" />
      <path d="M11 18.5h2" strokeLinecap="round" />
    </>
  ),
  laptop: (
    <>
      <rect x="4" y="4" width="16" height="11" rx="2" />
      <path d="M2 20h20l-1.5-3H3.5L2 20z" strokeLinejoin="round" />
    </>
  ),
  wand: (
    <>
      <path d="m4 20 11-11M14 4l1 2.5L17.5 7l-2.5 1L14 10.5 13 8l-2.5-1L13 6.5 14 4zM19 13l.7 1.8L21.5 15.5l-1.8.7L19 18l-.7-1.8L16.5 15.5l1.8-.7L19 13z" strokeLinecap="round" strokeLinejoin="round" />
    </>
  ),
  star: <path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9L12 3z" strokeLinejoin="round" />,
  "star-outline": <path d="m12 4 2.4 5 5.5.8-4 3.9.9 5.5L12 16.6 7.2 19.2l.9-5.5-4-3.9L9.6 9 12 4z" strokeLinejoin="round" />,
};

export function Icon({
  name,
  size = 17,
  strokeWidth = 1.9,
  className,
  ...rest
}: { name: IconName; size?: number; strokeWidth?: number } & Omit<SVGProps<SVGSVGElement>, "name">) {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      className={className}
      aria-hidden="true"
      focusable="false"
      {...rest}
    >
      {PATHS[name]}
    </svg>
  );
}
