import { useState } from "react";
import { SCENARIOS } from "../utils";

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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
      <div className="rs-card w-full max-w-sm space-y-3 border-rs-accent/50 p-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-rs-text">Добро пожаловать в RoadShield</h2>
          <span className="rounded-full bg-rs-accent/20 px-2 py-0.5 text-[9px] font-bold text-rs-accent">
            Шаг {step}/3
          </span>
        </div>

        {step === 1 && (
          <div className="space-y-2">
            <p className="text-[11px] text-rs-muted">
              Выберите сценарий работы — его всегда можно переключить в 1 клик на главной.
            </p>
            <div className="grid grid-cols-2 gap-1.5">
              {SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    onApplyScenario(sc.id);
                    setStep(2);
                  }}
                  className="rs-btn flex flex-col items-start gap-0.5 p-2 text-left"
                >
                  <span className="text-[11px] font-semibold">
                    {sc.icon} {sc.title}
                  </span>
                  <span className="text-[9px] text-rs-muted">{sc.hint}</span>
                </button>
              ))}
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-2">
            <p className="text-[11px] text-rs-muted">
              Найдите проверенные DPI-стойкие серверы автоматически или добавьте свой URI позже на вкладке «Серверы».
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                onDiscover();
                setStep(3);
              }}
              className="rs-btn-primary w-full py-2"
            >
              Найти и проверить серверы
            </button>
            <button type="button" onClick={() => setStep(3)} className="rs-btn w-full">
              Пропустить (настрою вручную)
            </button>
          </div>
        )}

        {step === 3 && (
          <div className="space-y-2">
            <p className="text-[11px] text-rs-muted">
              Всё готово! Нажмите большую кнопку «СТАРТ» на главной. Watchdog, GeoIP RU напрямую и AI Leak Guard уже настроены.
            </p>
            <button type="button" onClick={onClose} className="rs-btn-primary w-full py-2">
              Открыть RoadShield
            </button>
          </div>
        )}

        <div className="flex justify-end">
          <button type="button" onClick={onClose} className="text-[10px] text-rs-muted hover:text-rs-text">
            Закрыть мастер
          </button>
        </div>
      </div>
    </div>
  );
}
