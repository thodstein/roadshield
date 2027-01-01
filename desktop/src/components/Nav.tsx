import type { ReactNode } from "react";
import { Icon, type IconName } from "./icons";
import { cx } from "./ui";

export type TabKey = "home" | "servers" | "routes" | "mesh" | "settings";

export const NAV_ITEMS: { key: TabKey; label: string; icon: IconName }[] = [
  { key: "home", label: "Главная", icon: "home" },
  { key: "servers", label: "Серверы", icon: "server" },
  { key: "routes", label: "Маршруты", icon: "route" },
  { key: "mesh", label: "Меш", icon: "mesh" },
  { key: "settings", label: "Опции", icon: "settings" },
];

export const PAGE_META: Record<TabKey, { title: string; subtitle: string }> = {
  home: { title: "Главная", subtitle: "Состояние защиты и подключение" },
  servers: { title: "Серверы", subtitle: "Подбор, проверка и выбор узлов" },
  routes: { title: "Маршруты", subtitle: "Сервисы, домены, процессы и соединения" },
  mesh: { title: "MeshVPN", subtitle: "SmartRoute · вход → выход" },
  settings: { title: "Опции", subtitle: "Профиль, DNS, синхронизация и безопасность" },
};

function Brand() {
  return (
    <div className="rs-brand">
      <span className="rs-brand-mark">
        <Icon name="shield-check" size={21} strokeWidth={2} />
      </span>
      <span className="min-w-0">
        <span className="rs-brand-name block">RoadShield</span>
        <span className="rs-brand-sub block">Signal · Windows</span>
      </span>
    </div>
  );
}

export function SidebarNav({
  tab,
  onNavigate,
  footer,
}: {
  tab: TabKey;
  onNavigate: (tab: TabKey) => void;
  footer?: ReactNode;
}) {
  return (
    <aside className="rs-sidebar" aria-label="Основная навигация">
      <Brand />
      <nav className="rs-nav">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.key}
            type="button"
            className="rs-nav-item"
            aria-current={tab === item.key ? "page" : undefined}
            onClick={() => onNavigate(item.key)}
          >
            <span className="rs-nav-icon">
              <Icon name={item.icon} size={18} />
            </span>
            <span>{item.label}</span>
          </button>
        ))}
      </nav>
      {footer && <div className="rs-nav-foot">{footer}</div>}
    </aside>
  );
}

export function BottomNav({ tab, onNavigate }: { tab: TabKey; onNavigate: (tab: TabKey) => void }) {
  return (
    <nav className="rs-bottomnav" aria-label="Основная навигация">
      {NAV_ITEMS.map((item) => (
        <button
          key={item.key}
          type="button"
          className={cx("rs-nav-item")}
          aria-current={tab === item.key ? "page" : undefined}
          onClick={() => onNavigate(item.key)}
        >
          <span className="rs-nav-icon">
            <Icon name={item.icon} size={20} />
          </span>
          <span>{item.label}</span>
        </button>
      ))}
    </nav>
  );
}
