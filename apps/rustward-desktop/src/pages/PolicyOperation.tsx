/**
 * Confirmed Windows policy operation (1.1.2): prepare → review → confirm →
 * execute → verify, with a truthful result at every step.
 *
 * Nothing here changes Windows by itself. The RustWard service does the
 * work, only for an elevated Windows administrator who is signed in, and
 * only with the one-time confirmation it issued for exactly the plan shown.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { ShieldAlert, ShieldCheck, Undo2 } from "lucide-react";
import type {
  PolicyOperationKind,
  PolicyOperationPreviewView,
  PolicyOperationView,
  PolicyStoreView,
} from "../api/types";
import { toApiError, type ApiError } from "../api/client";
import { Badge, Button, Dialog, ErrorNotice } from "../components/ui";
import { useI18n } from "../i18n";
import type { TKey } from "../i18n/tr";
import { useApi } from "../lib/hooks";

type Phase =
  | { step: "preparing" }
  | { step: "review"; preview: PolicyOperationPreviewView }
  | { step: "executing"; preview: PolicyOperationPreviewView }
  | { step: "verifying"; op: PolicyOperationView }
  | { step: "result"; op: PolicyOperationView }
  | { step: "error"; error: ApiError; preview?: PolicyOperationPreviewView };

const PENDING = new Set(["applied_verification_pending", "rolled_back_verification_pending"]);
const POLL_MS = 3000;

function outcomeTone(outcome: string): "success" | "warning" | "danger" | "info" {
  if (outcome === "applied_verified" || outcome === "rolled_back_verified") return "success";
  if (outcome.startsWith("failed_rollback_incomplete")) return "danger";
  if (outcome.startsWith("failed")) return "danger";
  if (outcome.endsWith("incomplete")) return "warning";
  return "info";
}

function StoreBlock({ title, store }: { title: string; store: PolicyStoreView }) {
  const { t } = useI18n();
  return (
    <div className="rounded border border-slate-200 bg-slate-50 p-2 text-xs dark:border-slate-800 dark:bg-slate-900">
      <div className="font-semibold">{title}</div>
      {!store.key_exists ? (
        <p className="mt-1 text-slate-600 dark:text-slate-400">{t("policyop.storeEmpty")}</p>
      ) : (
        <div className="mt-1 space-y-1 font-mono text-[11px]">
          {store.values.map((v) => (
            <div key={v.name}>
              {v.name} = {v.value}
            </div>
          ))}
          {store.lists.map((l) => (
            <div key={l.name}>
              <div>{l.name}\</div>
              <ul className="pl-3">
                {l.entries.map((e) => (
                  <li key={e} className="break-all">
                    {e}
                  </li>
                ))}
              </ul>
            </div>
          ))}
          {(store.other_values > 0 || store.other_subkeys > 0) && (
            <div className="text-slate-500">
              {t("policyop.otherContent", { values: store.other_values, subkeys: store.other_subkeys })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function IdList({ label, ids }: { label: string; ids: string[] }) {
  const { t } = useI18n();
  return (
    <div>
      <div className="font-semibold">{label}</div>
      {ids.length === 0 ? (
        <div className="text-slate-500">{t("policyop.none")}</div>
      ) : (
        <ul className="list-disc pl-4 font-mono text-[11px]">
          {ids.map((id) => (
            <li key={id} className="break-all">
              {id}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function PreviewBody({ p }: { p: PolicyOperationPreviewView }) {
  const { t, pick, formatTime } = useI18n();
  const isApply = p.kind === "apply";
  return (
    <div className="space-y-3 text-sm" data-testid="policyop-preview">
      {p.blocked_reason && (
        <div role="alert" className="rounded border border-rose-300 bg-rose-50 p-2 text-xs text-rose-900 dark:border-rose-800 dark:bg-rose-950/40 dark:text-rose-200">
          <span className="font-semibold">{t("policyop.blocked")}: </span>
          {pick(p.blocked_reason.en, p.blocked_reason.tr)}
        </div>
      )}
      {p.nothing_to_do && !p.blocked_reason && (
        <div className="rounded border border-emerald-300 bg-emerald-50 p-2 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200">
          {t("policyop.nothingToDo")}
        </div>
      )}
      <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
        <div>
          <span className="font-semibold">{t("policyop.mode")}:</span> {p.policy_mode || "—"} · v{p.policy_version} ·{" "}
          <span className="font-mono">{p.revision_id}</span>
        </div>
        <div>
          <span className="font-semibold">{t("policyop.windows")}:</span>{" "}
          {p.windows_supported ? (
            <Badge tone="success">{t("policyop.supported")}</Badge>
          ) : (
            <Badge tone="danger">{t("policyop.unsupported")}</Badge>
          )}
          {p.windows_support_reason && (
            <span className="ml-1">{pick(p.windows_support_reason.en, p.windows_support_reason.tr)}</span>
          )}
        </div>
        {isApply && (
          <>
            <div>
              <span className="font-semibold">{t("policyop.allowedBrands")}:</span> {p.allowed_brands.join(", ") || "—"}
            </div>
            <div>
              <span className="font-semibold">{t("policyop.deniedBrands")}:</span> {p.denied_brands.join(", ") || "—"}
            </div>
          </>
        )}
      </div>

      {isApply && (
        <div className="grid grid-cols-1 gap-2 rounded border border-slate-200 p-2 text-xs dark:border-slate-800 sm:grid-cols-2">
          <IdList label="DenyDeviceIDs" ids={p.target.deny_device_ids} />
          <IdList label="AllowDeviceIDs" ids={p.target.allow_device_ids} />
          {p.target.deny_instance_ids.length > 0 && <IdList label="DenyInstanceIDs" ids={p.target.deny_instance_ids} />}
          {p.target.allow_instance_ids.length > 0 && <IdList label="AllowInstanceIDs" ids={p.target.allow_instance_ids} />}
          <div className="sm:col-span-2">
            DenyDeviceIDsRetroactive = {p.target.deny_device_retroactive ? "1" : "0"} · AllowDenyLayered ={" "}
            {p.target.layered ? "1" : t("policyop.untouched")} · DenyInstanceIDsRetroactive ={" "}
            {p.target.deny_instance_ids.length > 0 ? (p.target.deny_instance_retroactive ? "1" : "0") : t("policyop.untouched")}
          </div>
        </div>
      )}

      <StoreBlock title={t("policyop.currentStore")} store={p.current_store} />

      <div className="rounded border border-indigo-200 bg-indigo-50/60 p-2 text-xs dark:border-indigo-900 dark:bg-indigo-950/30">
        <div className="font-semibold">{t("policyop.steps")}</div>
        {p.changes.length === 0 ? (
          <div>{t("policyop.none")}</div>
        ) : (
          <ol className="list-decimal pl-5 font-mono text-[11px]" data-testid="policyop-steps">
            {p.changes.map((c, i) => (
              <li key={`${i}-${c}`} className="break-all">
                {c}
              </li>
            ))}
          </ol>
        )}
      </div>

      {p.third_party_kept.length > 0 && (
        <IdList label={t("policyop.thirdPartyKept")} ids={p.third_party_kept} />
      )}
      {p.conflicts.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 p-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
          <IdList label={t("policyop.conflicts")} ids={p.conflicts} />
        </div>
      )}
      {p.internal_disk_exclusions.length > 0 && (
        <IdList label={t("policyop.diskExclusions")} ids={p.internal_disk_exclusions} />
      )}

      <div className="rounded border border-slate-200 p-2 text-xs dark:border-slate-800">
        <span className="font-semibold">{t("policyop.baseline")}:</span> {pick(p.baseline.en, p.baseline.tr)}
      </div>
      {p.warnings.length > 0 && (
        <ul className="list-disc space-y-1 rounded border border-amber-300 bg-amber-50 p-2 pl-6 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
          {p.warnings.map((w) => (
            <li key={w.en}>{pick(w.en, w.tr)}</li>
          ))}
        </ul>
      )}
      <div className="text-[11px] text-slate-500">
        {t("policyop.fingerprint")}: <span className="font-mono">{p.plan_fingerprint.slice(0, 16)}…</span> ·{" "}
        {t("policyop.expires")}: {formatTime(p.expires_at_ms)}
      </div>
    </div>
  );
}

function ResultBody({ op, verifying }: { op: PolicyOperationView; verifying: boolean }) {
  const { t, pick, formatTime } = useI18n();
  return (
    <div className="space-y-3 text-sm" data-testid="policyop-result">
      <div
        role="status"
        className="flex flex-wrap items-center gap-2 rounded border border-slate-200 p-2 dark:border-slate-800"
      >
        <Badge tone={outcomeTone(op.outcome)}>{t(`policyop.outcome.${op.outcome}` as TKey)}</Badge>
        <span>{pick(op.message.en, op.message.tr)}</span>
      </div>
      {verifying && (
        <p role="status" data-testid="policyop-verifying" className="rounded border border-sky-300 bg-sky-50 p-2 text-xs text-sky-950 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-100">
          {t("policyop.verifying")}
        </p>
      )}
      <div className="grid grid-cols-1 gap-1 text-xs sm:grid-cols-2">
        <div>
          {t("policyop.storeVerified")}:{" "}
          <Badge tone={op.store_verified ? "success" : "warning"}>{op.store_verified ? t("common.yes") : t("common.no")}</Badge>
        </div>
        <div>
          {t("policyop.windowsVerified")}:{" "}
          <Badge tone={op.windows_verified ? "success" : "warning"}>{op.windows_verified ? t("common.yes") : t("common.no")}</Badge>
        </div>
        <div>
          {t("policyop.operationId")}: <span className="font-mono">{op.operation_id}</span>
        </div>
        <div>
          {t("policyop.time")}: {formatTime(op.updated_ms)}
          {op.last_verified_ms ? ` · ${t("policyop.lastVerified")}: ${formatTime(op.last_verified_ms)}` : ""}
        </div>
        <div>
          {t("policyop.actor")}: {op.actor} · {op.windows_account} {op.elevated ? `(${t("policyop.elevated")})` : ""}
        </div>
        {op.registry_pol_backup && (
          <div className="break-all">
            {t("policyop.backup")}: <span className="font-mono">{op.registry_pol_backup}</span>{" "}
            <span className="font-mono text-slate-500">{op.registry_pol_backup_sha256?.slice(0, 16)}…</span>
          </div>
        )}
        {op.failure_stage && (
          <div>
            {t("policyop.failedStage")}: <span className="font-mono">{op.failure_stage}</span>
          </div>
        )}
      </div>
      {op.changes_applied.length > 0 && <IdList label={t("policyop.applied")} ids={op.changes_applied} />}
      {op.windows_differences.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 p-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
          <IdList label={t("policyop.differences")} ids={op.windows_differences} />
        </div>
      )}
      {op.rollback_detail.length > 0 && <IdList label={t("policyop.rollbackDetail")} ids={op.rollback_detail} />}
      {op.conflicts.length > 0 && <IdList label={t("policyop.conflicts")} ids={op.conflicts} />}
      {op.windows_state && <StoreBlock title={t("policyop.windowsState")} store={op.windows_state} />}
      <p className="text-[11px] text-slate-500">{t("policyop.evidenceNote")}</p>
    </div>
  );
}

/** The whole flow, in one dialog. */
export function PolicyOperationDialog({
  kind,
  retroactive,
  expectedPolicyVersion,
  onClose,
}: {
  kind: PolicyOperationKind;
  retroactive: boolean;
  expectedPolicyVersion: number;
  onClose: (changed: boolean) => void;
}) {
  const { t } = useI18n();
  const api = useApi();
  const [phase, setPhase] = useState<Phase>({ step: "preparing" });
  const changed = useRef(false);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    api
      .preparePolicyOperation({ operation: kind, retroactive, expectedPolicyVersion })
      .then((preview) => alive.current && setPhase({ step: "review", preview }))
      .catch((e: unknown) => alive.current && setPhase({ step: "error", error: toApiError(e) }));
    return () => {
      alive.current = false;
    };
  }, [api, kind, retroactive, expectedPolicyVersion]);

  // Keep reading Windows back while the result is pending.
  const poll = useCallback(
    (op: PolicyOperationView) => {
      const deadline = op.verify_deadline_ms + 10_000;
      const tick = (current: PolicyOperationView) => {
        if (!alive.current) return;
        if (!PENDING.has(current.outcome) || Date.now() > deadline) {
          setPhase({ step: "result", op: current });
          return;
        }
        setPhase({ step: "verifying", op: current });
        setTimeout(() => {
          api
            .verifyPolicyOperation(current.operation_id)
            .then(tick)
            .catch((e: unknown) => alive.current && setPhase({ step: "error", error: toApiError(e) }));
        }, POLL_MS);
      };
      tick(op);
    },
    [api],
  );

  const execute = (preview: PolicyOperationPreviewView) => {
    setPhase({ step: "executing", preview });
    api
      .executePolicyOperation(preview.operation_id, preview.confirmation)
      .then((op) => {
        changed.current = true;
        if (alive.current) poll(op);
      })
      .catch((e: unknown) => alive.current && setPhase({ step: "error", error: toApiError(e), preview }));
  };

  const reverify = (op: PolicyOperationView) => {
    setPhase({ step: "verifying", op });
    api
      .verifyPolicyOperation(op.operation_id)
      .then((next) => alive.current && setPhase({ step: "result", op: next }))
      .catch((e: unknown) => alive.current && setPhase({ step: "error", error: toApiError(e) }));
  };

  const busy = phase.step === "preparing" || phase.step === "executing" || phase.step === "verifying";
  const title = kind === "apply" ? t("policyop.titleApply") : t("policyop.titleRollback");
  const confirmLabel = kind === "apply" ? t("manufacturers.plan.confirmButton") : t("policyop.confirmRollback");

  const footer = (
    <>
      <Button disabled={phase.step === "executing"} onClick={() => onClose(changed.current)}>
        {phase.step === "result" || phase.step === "verifying" ? t("common.close") : t("common.cancel")}
      </Button>
      {phase.step === "review" && (
        <Button
          variant="danger"
          icon={kind === "apply" ? <ShieldAlert className="size-4" aria-hidden /> : <Undo2 className="size-4" aria-hidden />}
          disabled={Boolean(phase.preview.blocked_reason) || phase.preview.nothing_to_do || !phase.preview.confirmation}
          onClick={() => execute(phase.preview)}
        >
          {confirmLabel}
        </Button>
      )}
      {phase.step === "executing" && (
        <Button variant="danger" busy disabled>
          {confirmLabel}
        </Button>
      )}
      {phase.step === "result" && phase.op.outcome.endsWith("incomplete") && (
        <Button icon={<ShieldCheck className="size-4" aria-hidden />} onClick={() => reverify(phase.op)}>
          {t("policyop.verifyAgain")}
        </Button>
      )}
    </>
  );

  return (
    <Dialog open title={title} onClose={() => !busy && onClose(changed.current)} footer={footer}>
      <div className="max-h-[70vh] space-y-3 overflow-y-auto pr-1">
        {phase.step === "preparing" && (
          <p role="status" className="rounded border border-sky-300 bg-sky-50 p-2 text-sm text-sky-950 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-100">
            {t("policyop.preparing")}
          </p>
        )}
        {phase.step === "review" && <PreviewBody p={phase.preview} />}
        {phase.step === "executing" && (
          <>
            <p role="status" data-testid="apply-submitting" className="rounded border border-sky-300 bg-sky-50 p-2 text-sm text-sky-950 dark:border-sky-800 dark:bg-sky-950/40 dark:text-sky-100">
              {t("policyop.executing")}
            </p>
            <PreviewBody p={phase.preview} />
          </>
        )}
        {(phase.step === "verifying" || phase.step === "result") && (
          <ResultBody op={phase.op} verifying={phase.step === "verifying"} />
        )}
        {phase.step === "error" && (
          <div data-testid="apply-result-error" className="space-y-2">
            <ErrorNotice error={phase.error} />
            <p className="text-xs text-slate-700 dark:text-slate-300">{t("manufacturers.plan.notApplied")}</p>
            {phase.preview && <PreviewBody p={phase.preview} />}
          </div>
        )}
      </div>
    </Dialog>
  );
}

/** Relaunch through the Windows consent prompt when this window is not elevated. */
export function ElevationPrompt() {
  const { t } = useI18n();
  const api = useApi();
  const [state, setState] = useState<"idle" | "waiting" | "cancelled" | "started" | "failed">("idle");
  const [error, setError] = useState<ApiError | null>(null);
  const run = () => {
    setState("waiting");
    setError(null);
    api
      .relaunchElevated()
      .then((r) => setState(r))
      .catch((e: unknown) => {
        setError(toApiError(e));
        setState("failed");
      });
  };
  return (
    <div className="space-y-2 rounded border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100" data-testid="elevation-prompt">
      <p>{t("policyop.needsElevation")}</p>
      <Button variant="primary" busy={state === "waiting"} disabled={state === "waiting" || state === "started"} onClick={run}>
        {t("policyop.relaunchElevated")}
      </Button>
      {state === "waiting" && <p role="status">{t("policyop.uacWaiting")}</p>}
      {state === "cancelled" && <p role="status">{t("policyop.uacCancelled")}</p>}
      {state === "started" && <p role="status">{t("policyop.uacStarted")}</p>}
      {state === "failed" && error && <ErrorNotice error={error} />}
    </div>
  );
}
