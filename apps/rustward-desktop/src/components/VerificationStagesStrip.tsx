import type { VerificationStagesView } from "../api/types";
import { useI18n } from "../i18n";
import { Badge, type Tone } from "./ui";

export function VerificationStagesStrip({
  verification,
}: {
  verification?: VerificationStagesView | null | undefined;
}) {
  const { t, pick } = useI18n();
  if (!verification) return null;

  const stages: Array<{ key: string; active: boolean; tone: Tone }> = [
    {
      key: "verification.stage.planned",
      active: verification.policy_planned,
      tone: verification.policy_planned ? "info" : "neutral",
    },
    {
      key: "verification.stage.written",
      active: verification.policy_written,
      tone: verification.policy_written ? "info" : "neutral",
    },
    {
      key: "verification.stage.readback",
      active: verification.policy_readback_ok,
      tone: verification.policy_readback_ok ? "info" : "neutral",
    },
    {
      key: "verification.stage.deviceVerified",
      active: verification.device_enforcement_verified,
      tone: verification.device_enforcement_verified ? "success" : "neutral",
    },
    {
      key: "verification.stage.partialOrUnverified",
      active: verification.enforcement_partial_or_unverified,
      tone: verification.enforcement_partial_or_unverified ? "warning" : "neutral",
    },
  ];

  return (
    <div
      className="rounded-md border border-slate-200 bg-white/80 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-900/60"
      data-testid="verification-stages"
      data-stage={verification.stage_code}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-slate-700 dark:text-slate-200">
          {t("verification.title")}
        </span>
        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
          {t("verification.counts", {
            verified: verification.verified_denied_devices,
            unverified: verification.unverified_or_accessible_denied_devices,
          })}
        </span>
      </div>
      <div className="mt-2 flex flex-wrap gap-1.5">
        {stages.map((s) => (
          <Badge key={s.key} tone={s.tone}>
            {s.active ? "✓ " : "○ "}
            {t(s.key as Parameters<typeof t>[0])}
          </Badge>
        ))}
        {verification.external_denial_observed && (
          <Badge tone="warning" data-testid="verify-stage-externalDenial">
            {"! "}
            {t("verification.stage.externalDenial")}
          </Badge>
        )}
      </div>
      <p className="mt-1.5 text-slate-600 dark:text-slate-300">
        {pick(verification.summary_en, verification.summary_tr)}
      </p>
    </div>
  );
}
