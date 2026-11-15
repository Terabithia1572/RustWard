import type { LifecycleView } from "../api/types";
import { useI18n } from "../i18n";
import type { TKey } from "../i18n/tr";
import { Badge, type Tone } from "./ui";

/** Main path from a policy idea to Windows refusing a device. */
const STEPS: { key: TKey; states: string[] }[] = [
  { key: "life.step.draft", states: ["policy_draft"] },
  { key: "life.step.prepared", states: ["prepared", "awaiting_administrator"] },
  { key: "life.step.applied", states: ["applied", "verification_failed"] },
  { key: "life.step.policyVerified", states: ["verification_pending"] },
  { key: "life.step.denialVerified", states: ["verified_enforced"] },
];

const TONE: Record<string, Tone> = {
  simulation: "neutral",
  policy_draft: "warning",
  prepared: "warning",
  awaiting_administrator: "warning",
  applied: "warning",
  verification_pending: "info",
  verified_enforced: "success",
  verification_failed: "danger",
  rollback_pending: "warning",
  rolled_back: "neutral",
  unknown: "warning",
};

/**
 * The enforcement lifecycle, derived by the service from Windows evidence.
 * Only `verified_enforced` is shown as success; every earlier step says what
 * is still missing.
 */
export function LifecyclePanel({ l }: { l: LifecycleView | undefined }) {
  const { t, pick, formatTime, tx } = useI18n();
  if (!l) return null;
  const reached = STEPS.findIndex((s) => s.states.includes(l.state));
  const failed = l.state === "verification_failed";
  return (
    <section
      data-testid="lifecycle"
      data-state={l.state}
      aria-label={t("life.title")}
      className="rounded-lg border border-slate-200 bg-white p-3.5 text-sm dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t("life.title")}</h2>
          <Badge tone={TONE[l.state] ?? "neutral"}>
            <span data-testid="lifecycle-label">{pick(l.label_en, l.label_tr)}</span>
          </Badge>
          {!l.workflow_transition && (
            <Badge tone="warning" title={t("life.outOfBandHint")}>
              {t("life.outOfBand")}
            </Badge>
          )}
        </div>
        <span className="text-xs text-slate-500">
          {l.evidence === "windows" ? t("life.evidence.windows") : t("life.evidence.preview")}
          {l.since_ms != null && <> · {t("life.since", { time: formatTime(l.since_ms) })}</>}
        </span>
      </div>
      <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300" data-testid="lifecycle-detail">
        {pick(l.detail_en, l.detail_tr)}
      </p>
      <ol className="mt-3 grid grid-cols-5 gap-1.5" aria-label={t("life.path")}>
        {STEPS.map((s, i) => {
          const current = i === reached;
          const done = reached > i;
          const tone =
            current && failed
              ? "border-rose-400 bg-rose-50 text-rose-900 dark:border-rose-800 dark:bg-rose-950/40 dark:text-rose-200"
              : current && l.verified_enforcement
                ? "border-emerald-400 bg-emerald-50 text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200"
                : current
                  ? "border-sky-400 bg-sky-50 text-sky-900 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-200"
                  : done
                    ? "border-slate-300 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300"
                    : "border-dashed border-slate-200 text-slate-400 dark:border-slate-800 dark:text-slate-600";
          return (
            <li
              key={s.key}
              aria-current={current ? "step" : undefined}
              data-step-state={current ? "current" : done ? "done" : "todo"}
              className={`rounded border px-2 py-1.5 text-[11px] leading-tight ${tone}`}
            >
              <span className="mr-1 font-mono opacity-70">{i + 1}</span>
              {t(s.key)}
            </li>
          );
        })}
      </ol>
      {l.previous_state && (
        <p className="mt-2 text-[11px] text-slate-500">
          {t("life.previous", { state: tx("life.state", l.previous_state) })}
        </p>
      )}
    </section>
  );
}
