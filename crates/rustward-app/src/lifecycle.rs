//! Derives the enforcement lifecycle from evidence and records every change
//! of state in the audit trail.
//!
//! The state is never set by a request: it is recomputed from the captured
//! Windows policy, the device observation and the audit trail. The dashboard
//! shows the derived state without writing anything. On every service tick
//! and after every successful administrator request the state is compared
//! with the last recorded one, and a change is appended to the audit trail as
//! an `enforcement_state_changed` event.

use rustward_enforcement::CompoundPolicyPlanView;
use rustward_enforcement::lifecycle::{
    LifecycleFacts, LifecycleState, SessionFact, derive, is_workflow_transition,
};
use rustward_enforcement::policy_inspect::CapturedPolicy;
use rustward_ipc::IpcError;
use rustward_ipc::messages::{LifecycleView, WindowsProtectionView};
use rustward_storage::{EventFilter, NewEvent, SecurityEvent, Severity};

use crate::v11::DashboardProtectionSummary;
use crate::{AppService, Inner, empty_snapshot, storage_err, v11};

/// Audit kind of a lifecycle change.
pub(crate) const STATE_CHANGED: &str = "enforcement_state_changed";

/// Events that put (or try to put) a policy into Windows.
const APPLY_KINDS: [&str; 5] = [
    "enforcement_session_prepared",
    "enforcement_session_apply_verified",
    "device_enforcement_applied",
    "compound_enforcement_applied",
    "startup_reconcile_applied",
];
/// Events that start a rollback RustWard performs itself.
const ROLLBACK_STARTED_KINDS: [&str; 2] = [
    "enforcement_rollback_started",
    "compound_enforcement_rollback_started",
];
/// Events that record a rollback verified by reading Windows back.
const ROLLBACK_VERIFIED_KINDS: [&str; 3] = [
    "enforcement_session_rollback_verified",
    "compound_enforcement_rollback_verified",
    "device_enforcement_restored",
];

fn latest(g: &Inner, kind: &str) -> Result<Option<SecurityEvent>, IpcError> {
    Ok(g.store
        .list_events(&EventFilter {
            kind: Some(kind.into()),
            limit: Some(1),
            ..EventFilter::default()
        })
        .map_err(storage_err)?
        .into_iter()
        .next())
}

fn latest_id(g: &Inner, kinds: &[&str]) -> Result<i64, IpcError> {
    let mut max = 0;
    for k in kinds {
        if let Some(e) = latest(g, k)? {
            max = max.max(e.id);
        }
    }
    Ok(max)
}

fn detail(state: LifecycleState, f: &LifecycleFacts) -> (String, String) {
    use LifecycleState as S;
    let n = f.denied_now;
    match state {
        S::Simulation if !f.windows_evidence => (
            "Önizleme: Windows politikası ve cihaz durumu okunmuyor. Gösterilen kararlar yalnızca RustWard'ın değerlendirmesidir.".into(),
            "Preview: no Windows policy or device state is read. The decisions shown are RustWard's evaluation only.".into(),
        ),
        S::Simulation => (
            "Windows'ta hiçbir Aygıt Yükleme Kısıtlaması kuralı yok. RustWard'ın kararları yalnızca değerlendirmedir; hiçbir cihaz engellenmiyor.".into(),
            "Windows contains no Device Installation Restriction rule. RustWard's decisions are evaluations only; no device is blocked.".into(),
        ),
        S::PolicyDraft => (
            "Üretici kuralları değişti ama Windows için hiçbir şey hazırlanmadı ve uygulanmadı. Windows hiçbir cihazı engellemiyor.".into(),
            "The manufacturer rules changed, but nothing has been prepared for or applied to Windows. Windows blocks no device.".into(),
        ),
        S::Prepared => (
            "Değişiklik hazırlandı ve önceki Windows politikası kaydedildi. Windows henüz değiştirilmedi; uygulamak için yönetici onayı gerekir.".into(),
            "The change is prepared and the previous Windows policy is saved. Windows has not been changed; applying needs administrator confirmation.".into(),
        ),
        S::AwaitingAdministrator => (
            "Değişiklik hazırlandı ve önceki Windows politikası kaydedildi. RustWard Windows'u değiştirmez: adımları yöneticinin Grup İlkesi Düzenleyicisi'nde elle uygulaması gerekir.".into(),
            "The change is prepared and the previous Windows policy is saved. RustWard does not change Windows: the administrator must apply the steps by hand in the Group Policy Editor.".into(),
        ),
        S::Applied => (
            format!(
                "Windows'ta kısıtlama kuralları var, ancak geri okunan politika RustWard'ın beklediği politikayla aynı değil. Windows şu anda {n} bağlı cihazın kurulumunu reddediyor; bu, politikanın doğrulandığı anlamına gelmez."
            ),
            format!(
                "Windows contains restriction rules, but the policy read back is not the policy RustWard expects. Windows currently refuses the installation of {n} connected device(s); that does not verify the policy."
            ),
        ),
        S::VerificationPending => (
            "Windows politikası geri okundu ve beklenen politikayla birebir aynı. Reddedilmesi gereken bir cihaz bağlı olmadığı için gerçek bir Windows engeli henüz gözlenmedi.".into(),
            "The Windows policy was read back and equals the expected policy exactly. No device that should be refused is connected, so no actual Windows denial has been observed yet.".into(),
        ),
        S::VerifiedEnforced => (
            format!(
                "Windows politikası beklenen politikayla birebir aynı ve Windows şu anda {n} bağlı cihazın kurulumunu reddediyor (Kod 1/28). Okuma ve yazma erişimi RustWard tarafından test edilmedi."
            ),
            format!(
                "The Windows policy equals the expected policy exactly and Windows currently refuses the installation of {n} connected device(s) (Code 1/28). Read and write access were not tested by RustWard."
            ),
        ),
        S::VerificationFailed => (
            "Windows'taki durum politikayla çelişiyor: politikanın reddettiği bir cihaz kullanılabilir ya da durumu bilinmiyor, veya Windows politikası ne önceki ne de beklenen durumla eşleşiyor. Koruma varsayılmamalıdır.".into(),
            "The state in Windows contradicts the policy: a device the policy denies is usable or in an unknown state, or the Windows policy matches neither the previous nor the expected state. Do not assume protection.".into(),
        ),
        S::RollbackPending => (
            "Geri alma başlatıldı ya da yapıldı, ancak Windows'un kaydedilen önceki politikaya döndüğü henüz doğrulanmadı.".into(),
            "A rollback was started or made, but Windows has not yet been verified to be back at the saved previous policy.".into(),
        ),
        S::RolledBack => (
            "Windows politikası geri okundu ve kaydedilen önceki politikayla aynı. Windows hiçbir cihazı RustWard politikasıyla engellemiyor.".into(),
            "The Windows policy was read back and equals the saved previous policy. Windows blocks no device through a RustWard policy.".into(),
        ),
        S::Unknown => (
            "Windows politikası okunamadı. Koruma durumu hakkında hiçbir şey söylenemez.".into(),
            "The Windows policy could not be read. Nothing can be said about the protection state.".into(),
        ),
    }
}

impl AppService {
    /// A lifecycle state has been recorded before.
    pub(crate) fn lifecycle_recorded(g: &Inner) -> Result<bool, IpcError> {
        Ok(latest(g, STATE_CHANGED)?.is_some())
    }

    /// Session fact of the guided workflow, read-only.
    fn session_fact(
        &self,
        g: &Inner,
        captured: &Result<CapturedPolicy, String>,
    ) -> Result<SessionFact, IpcError> {
        self.guided_session_fact(g, captured)
    }

    /// Collect the facts the lifecycle is derived from.
    fn lifecycle_facts(
        &self,
        g: &Inner,
        captured: &Result<CapturedPolicy, String>,
        plan: Option<&CompoundPolicyPlanView>,
        wp: &WindowsProtectionView,
        prot: &DashboardProtectionSummary,
    ) -> Result<LifecycleFacts, IpcError> {
        let source = self.policy_source_name();
        let windows_evidence = !matches!(source, "fixture" | "unavailable");
        let session = if captured.is_ok() {
            self.session_fact(g, captured)?
        } else {
            SessionFact::None
        };
        let applied = latest_id(g, &APPLY_KINDS)?;
        let rb_started = latest_id(g, &ROLLBACK_STARTED_KINDS)?;
        let rb_verified = latest_id(g, &ROLLBACK_VERIFIED_KINDS)?;
        // Inside a session the denial only counts once RustWard's own
        // read-back verification has been recorded for it.
        let denied_now = match session {
            SessionFact::MatchesExpected if wp.state != "verified_active" => 0,
            _ => wp.denied_now,
        };
        Ok(LifecycleFacts {
            windows_evidence,
            policy_readable: captured.is_ok(),
            restrictions_present: !matches!(wp.state.as_str(), "inactive" | "unknown"),
            draft_pending: prot.pending_policy_apply,
            session,
            application_available: wp.automated_apply_available,
            read_back_matches: plan
                .is_some_and(|p| p.observed.raw_gpo_present && p.diff.is_synchronized),
            denied_now,
            // The manufacturer plan's contradictions say nothing about an
            // administrator session, whose expected policy is its own.
            contradiction: session == SessionFact::None && prot.contradiction,
            rollback_started: rb_started > rb_verified && rb_started > applied,
            rollback_verified: rb_verified > 0 && rb_verified > applied && rb_verified > rb_started,
        })
    }

    /// Derive the lifecycle, record a change of state, and return the view.
    pub(crate) fn lifecycle_view(
        &self,
        g: &mut Inner,
        captured: &Result<CapturedPolicy, String>,
        plan: Option<&CompoundPolicyPlanView>,
        wp: &WindowsProtectionView,
        prot: &DashboardProtectionSummary,
        record: bool,
    ) -> Result<LifecycleView, IpcError> {
        let facts = self.lifecycle_facts(g, captured, plan, wp, prot)?;
        let state = derive(&facts);
        let last = latest(g, STATE_CHANGED)?;
        let last_state = last
            .as_ref()
            .and_then(|e| e.details.get("to").and_then(serde_json::Value::as_str))
            .and_then(LifecycleState::from_code);
        // A policy that shows up in Windows without RustWard having prepared
        // or applied anything since the last recorded state was put there by
        // someone else (for example with the Group Policy Editor).
        let in_windows = |s: LifecycleState| {
            matches!(
                s,
                LifecycleState::Applied
                    | LifecycleState::VerificationPending
                    | LifecycleState::VerifiedEnforced
                    | LifecycleState::VerificationFailed
            )
        };
        let attributed = !in_windows(state)
            || last_state.is_some_and(in_windows)
            || facts.session != SessionFact::None
            || last_state == Some(LifecycleState::Unknown)
            || latest_id(g, &APPLY_KINDS)? > last.as_ref().map_or(0, |e| e.id);
        let follows_workflow =
            attributed && last_state.is_none_or(|from| is_workflow_transition(from, state));
        let (since_ms, previous, workflow) = if last_state == Some(state) {
            let e = last.as_ref();
            (
                e.map(|e| e.utc_ms),
                e.and_then(|e| e.details.get("from").and_then(serde_json::Value::as_str))
                    .filter(|s| *s != "none")
                    .map(str::to_string),
                e.and_then(|e| {
                    e.details
                        .get("workflow_transition")
                        .and_then(serde_json::Value::as_bool)
                })
                .unwrap_or(true),
            )
        } else if !record {
            // Not recorded yet (the next service tick or administrator
            // request records it): report the change without a timestamp.
            (
                None,
                last_state.map(|s| s.code().to_string()),
                follows_workflow,
            )
        } else {
            let workflow = follows_workflow;
            let from = last_state.map_or("none", LifecycleState::code);
            let severity = if matches!(
                state,
                LifecycleState::VerificationFailed | LifecycleState::Unknown
            ) || !workflow
            {
                Severity::Warning
            } else {
                Severity::Info
            };
            g.store
                .append_event(&NewEvent {
                    severity,
                    kind: STATE_CHANGED.into(),
                    device_key: None,
                    message: format!(
                        "enforcement state: {from} -> {}{}",
                        state.code(),
                        if workflow {
                            ""
                        } else {
                            " (changed outside the RustWard workflow)"
                        }
                    ),
                    simulated: !facts.windows_evidence,
                    enforcement_state: self.enforcement_state_code().into(),
                    policy_version: None,
                    details: serde_json::json!({
                        "from": from,
                        "to": state.code(),
                        "workflow_transition": workflow,
                        "evidence": if facts.windows_evidence { "windows" } else { "preview" },
                        "facts": facts,
                    }),
                })
                .map_err(storage_err)?;
            (
                Some(self.clock.now_ms()),
                last_state.map(|s| s.code().to_string()),
                workflow,
            )
        };
        let (detail_tr, detail_en) = detail(state, &facts);
        Ok(LifecycleView {
            state: state.code().into(),
            label_tr: state.label_tr().into(),
            label_en: state.label_en().into(),
            detail_tr,
            detail_en,
            evidence: if facts.windows_evidence {
                "windows"
            } else {
                "preview"
            }
            .into(),
            verified_enforcement: state.is_verified_enforcement(),
            denied_now: facts.denied_now,
            since_ms,
            previous_state: previous,
            workflow_transition: workflow,
        })
    }

    /// Evaluate and record the lifecycle without a dashboard request (the
    /// service calls this on every tick).
    pub(crate) fn evaluate_lifecycle(
        &self,
        g: &mut Inner,
        captured: &Result<CapturedPolicy, String>,
    ) -> Result<LifecycleView, IpcError> {
        let validated = Self::validated(&g.store).ok();
        let plan = validated.as_ref().map(|v| {
            let snap = g.last.clone().unwrap_or_else(empty_snapshot);
            rustward_enforcement::compound_policy::compile_compound_policy(
                &v.policy,
                &v.catalog,
                &snap.devices,
                captured.as_ref().ok().map(|c| &c.values),
                true,
            )
        });
        let wp = self.windows_protection(g, captured.clone())?;
        let synthetic = g
            .store
            .list_devices(false)
            .map_err(storage_err)?
            .iter()
            .any(|d| d.synthetic);
        let prot = v11::compute_dashboard_protection(
            self,
            &g.store,
            plan.as_ref(),
            &wp,
            synthetic,
            validated.as_ref(),
        );
        self.lifecycle_view(g, captured, plan.as_ref(), &wp, &prot, true)
    }
}
