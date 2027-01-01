import { useState } from "react";
import { SCENARIOS } from "../utils";
import { Button, Modal } from "./ui";
import { Icon } from "./icons";

export function OnboardingModal({
  busy,
  onApplyScenario,
  onDiscover,
  onClose,
}: {
  busy: boolean;
  onApplyScenario: (id: "train" | "ai_pro" | "hotel" | "home") => void;
  onDiscover: () => void;
  onClose: () => void;
}) {
  const [step, setStep] = useState<1 | 2 | 3>(1);

  return (
    <Modal
      onClose={onClose}
      width={440}
      icon="shield-check"
      title={
        <span className="flex items-center gap-2">
          Добро пожаловать
          <span className="badge badge-accent">Шаг {step}/3</span>
        </span>
      }
      footer={
        <Button variant="ghost" size="sm" onClick={onClose}>
          Закрыть мастер
        </Button>
      }
    >
      {step === 1 && (
        <div className="flex flex-col gap-3">
          <p className="t-sm t-muted">
            Выберите сценарий работы — его всегда можно переключить в один клик на главной.
          </p>
          <div className="grid grid-cols-2 gap-2">
            {SCENARIOS.map((sc) => (
              <button
                key={sc.id}
                type="button"
                disabled={busy}
                onClick={() => {
                  onApplyScenario(sc.id);
                  setStep(2);
                }}
                className="list-row !flex-col !items-start !gap-1 !p-3 text-left hover:!border-[rgb(var(--rs-accent)/0.5)]"
              >
                <span className="flex items-center gap-2 text-[13px] font-bold text-[rgb(var(--rs-text))]">
                  <span aria-hidden="true" className="text-[16px] leading-none">
                    {sc.icon}
                  </span>
                  {sc.title}
                </span>
                <span className="text-[10.5px] leading-snug text-[rgb(var(--rs-muted))]">{sc.hint}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="flex flex-col gap-3">
          <div className="empty-icon !mb-0 self-start">
            <Icon name="server" size={22} />
          </div>
          <p className="t-sm t-muted">
            Найдите проверенные DPI-стойкие серверы автоматически или добавьте свой URI позже на вкладке
            «Серверы».
          </p>
          <Button
            variant="primary"
            block
            loading={busy}
            icon="search"
            onClick={() => {
              onDiscover();
              setStep(3);
            }}
          >
            Найти и проверить серверы
          </Button>
          <Button variant="ghost" block onClick={() => setStep(3)}>
            Пропустить — настрою вручную
          </Button>
        </div>
      )}

      {step === 3 && (
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-3 rounded-xl border border-[rgb(var(--ok)/0.3)] bg-[rgb(var(--ok)/0.09)] p-3">
            <span className="text-[rgb(var(--ok))]">
              <Icon name="check-circle" size={26} />
            </span>
            <p className="t-sm">
              Всё готово. Нажмите большую кнопку питания на главной. Watchdog, GeoIP RU напрямую и AI Leak
              Guard уже настроены.
            </p>
          </div>
          <Button variant="primary" block icon="power" onClick={onClose}>
            Открыть RoadShield
          </Button>
        </div>
      )}
    </Modal>
  );
}
