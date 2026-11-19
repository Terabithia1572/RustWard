//! Confirmed Windows policy operations (1.1.2).
//!
//! The only way RustWard changes Windows policy. One operation is:
//!
//! 1. **Prepare** (`PreparePolicyOperation`): compile the plan, read the
//!    Local Group Policy store, compute the exact steps, and issue a
//!    one-time confirmation bound to the plan fingerprint, the Windows
//!    account and an expiry. Nothing changes.
//! 2. **Execute** (`ExecutePolicyOperation`): accepted only with that
//!    confirmation, from the same account, before expiry, with the plan
//!    unchanged. Backs up `Registry.pol`, records the durable baseline,
//!    executes the edit as one Group Policy transaction, reads the store
//!    back, then asks Windows to refresh policy.
//! 3. **Verify** (`VerifyPolicyOperation`): read the effective registry
//!    (what Windows' policy processing wrote) and compare.
//!
//! The requesting process must be an elevated administrator (admin pipe,
//! checked by the service from the Windows token) and signed in as a
//! RustWard administrator. The client sends only an operation id and the
//! confirmation; every value written comes from the service's own plan.

use std::collections::BTreeMap;

use rustward_enforcement::compound_policy::{
    CompoundPolicyPlanView, ConfiguredIntention, LocalizedText, validate_hardware_id,
};
use rustward_enforcement::policy_transaction::{
    self as tx, AppliedChanges, ListName, PlannedEdit, PolicyTarget, RestrictionsSnapshot,
};
use rustward_ipc::messages::{
    PolicyListView, PolicyOperationKind, PolicyOperationPreviewView, PolicyOperationStatusView,
    PolicyOperationView, PolicyStoreView, PolicyTargetView, PolicyValueView, TextTrEn,
};
use rustward_ipc::{ClientIdentity, ErrorCode, IpcError};
use rustward_storage::auth::{constant_time_str_eq, generate_random_hex_token};
use rustward_storage::{ApprovedPolicyRecord, PolicyOperationRow, Severity, sha256_hex};
use serde::{Deserialize, Serialize};

use super::{AppService, storage_err};

/// A confirmation is valid this long.
const CONFIRMATION_TTL_MS: i64 = 10 * 60 * 1000;
/// After this long a still-missing effective result counts as incomplete.
const VERIFY_WINDOW_MS: i64 = 120 * 1000;
/// Prepared operations kept at most (older ones are dropped).
const PENDING_LIMIT: usize = 8;

/// A prepared, not yet executed operation (memory only; a service restart
/// invalidates every confirmation).
#[derive(Debug, Clone)]
pub(crate) struct PendingPolicyOp {
    kind: PolicyOperationKind,
    confirmation: String,
    fingerprint: String,
    account: String,
    created_ms: i64,
    expires_ms: i64,
    retroactive: bool,
    policy_version: u64,
}

/// Durable record of one operation (`policy_operations.record_json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperationRecord {
    operation_id: String,
    kind: PolicyOperationKind,
    outcome: String,
    created_ms: i64,
    updated_ms: i64,
    plan_fingerprint: String,
    policy_version: u64,
    revision_id: String,
    actor: String,
    windows_account: String,
    windows_sid: Option<String>,
    elevated: bool,
    request_origin: String,
    confirmed_by_user: bool,
    target: PolicyTarget,
    /// What an apply changed (the durable baseline used by rollback).
    changes: Option<AppliedChanges>,
    undoes_operation_id: Option<String>,
    legacy_cleanup: bool,
    planned_steps: Vec<String>,
    conflicts: Vec<String>,
    expected_after: Option<RestrictionsSnapshot>,
    store_after: Option<RestrictionsSnapshot>,
    registry_pol_existed: bool,
    registry_pol_backup: Option<String>,
    registry_pol_backup_sha256: Option<String>,
    store_verified: bool,
    windows_verified: bool,
    windows_differences: Vec<String>,
    windows_state: Option<RestrictionsSnapshot>,
    last_verified_ms: Option<i64>,
    verify_deadline_ms: i64,
    failure_stage: Option<String>,
    failure_error: Option<String>,
    rollback_detail: Vec<String>,
    rescan_done: bool,
}

fn txt(tr: impl Into<String>, en: impl Into<String>) -> LocalizedText {
    LocalizedText {
        tr: tr.into(),
        en: en.into(),
    }
}

fn outcome_message(r: &OperationRecord) -> LocalizedText {
    let err = r.failure_error.clone().unwrap_or_default();
    match r.outcome.as_str() {
        "writing" => txt(
            "İşlem yazılırken kesildi; Windows'un durumu doğrulanmalı.",
            "The operation was interrupted while writing; the Windows state must be verified.",
        ),
        "applied_verified" => txt(
            "Uygulandı ve doğrulandı: ilke deposu ve Windows'un etkin kayıt defteri planla eşleşiyor.",
            "Applied and verified: the policy store and Windows' effective registry match the plan.",
        ),
        "applied_verification_pending" => txt(
            "İlke deposuna yazıldı ve geri okundu. Windows ilkeyi işliyor; etkin kayıt defteri doğrulanıyor.",
            "Written to the policy store and read back. Windows is processing the policy; the effective registry is being verified.",
        ),
        "applied_verification_incomplete" => txt(
            "Uygulandı, ancak doğrulama tamamlanmadı: Windows'un etkin kayıt defteri henüz planla eşleşmiyor. Farklar aşağıdadır; daha sonra yeniden doğrulayın.",
            "Applied, but verification is incomplete: Windows' effective registry does not match the plan yet. The differences are listed; verify again later.",
        ),
        "failed_nothing_changed" => txt(
            format!("Uygulama başarısız oldu; Windows ilke deposu değişmedi. {err}"),
            format!("Application failed; the Windows policy store was not changed. {err}"),
        ),
        "failed_rolled_back" => txt(
            format!(
                "Uygulama başarısız oldu ve önceki durum geri yüklendi (geri okunarak doğrulandı). {err}"
            ),
            format!(
                "Application failed and the previous state was restored (verified by reading it back). {err}"
            ),
        ),
        "failed_rollback_incomplete" => txt(
            format!(
                "Uygulama başarısız oldu ve önceki durum TAM geri yüklenemedi. İlke deposu kısmen değişmiş olabilir. Registry.pol yedeği ile elle geri yükleyin (Geri Alma Kılavuzu). {err}"
            ),
            format!(
                "Application failed and the previous state could NOT be fully restored. The policy store may be partly changed. Restore by hand from the Registry.pol backup (Rollback guide). {err}"
            ),
        ),
        "rolled_back_verified" => txt(
            "Geri alındı ve doğrulandı: RustWard'un değişiklikleri kaldırıldı, önceki değerler geri yüklendi; Windows'un etkin kayıt defteri eşleşiyor.",
            "Rolled back and verified: RustWard's changes were removed and the previous values restored; Windows' effective registry matches.",
        ),
        "rolled_back_verification_pending" => txt(
            "Geri alma ilke deposuna yazıldı ve geri okundu. Windows ilkeyi işliyor; etkin kayıt defteri doğrulanıyor.",
            "The rollback was written to the policy store and read back. Windows is processing the policy; the effective registry is being verified.",
        ),
        "rolled_back_verification_incomplete" => txt(
            "Geri alındı, ancak doğrulama tamamlanmadı: Windows'un etkin kayıt defteri henüz beklenen durumu göstermiyor. Daha sonra yeniden doğrulayın.",
            "Rolled back, but verification is incomplete: Windows' effective registry does not show the expected state yet. Verify again later.",
        ),
        other => txt(format!("Durum: {other}"), format!("State: {other}")),
    }
}

fn store_view(source: &str, s: &RestrictionsSnapshot) -> PolicyStoreView {
    PolicyStoreView {
        source: source.into(),
        key_exists: s.key_exists,
        values: s
            .flags
            .iter()
            .map(|(f, v)| PolicyValueView {
                name: f.value_name().into(),
                value: v.display(),
            })
            .collect(),
        lists: s
            .lists
            .iter()
            .filter(|(_, l)| l.exists)
            .map(|(name, l)| PolicyListView {
                name: name.key_name().into(),
                entries: l
                    .entries
                    .iter()
                    .map(|(n, v)| format!("{n} = {}", v.as_text().unwrap_or_else(|| v.display())))
                    .collect(),
            })
            .collect(),
        other_values: s.other_values,
        other_subkeys: s.other_subkeys,
    }
}

fn target_view(t: &PolicyTarget) -> PolicyTargetView {
    PolicyTargetView {
        deny_device_ids: t.deny_device_ids.clone(),
        allow_device_ids: t.allow_device_ids.clone(),
        deny_instance_ids: t.deny_instance_ids.clone(),
        allow_instance_ids: t.allow_instance_ids.clone(),
        deny_device_retroactive: t.deny_device_retroactive,
        deny_instance_retroactive: t.deny_instance_retroactive,
        layered: t.needs_layering(),
    }
}

fn target_from_plan(plan: &CompoundPolicyPlanView, retroactive: bool) -> PolicyTarget {
    PolicyTarget {
        deny_device_ids: plan.compiled.deny_hardware_ids.clone(),
        allow_device_ids: plan.compiled.allow_hardware_ids.clone(),
        deny_instance_ids: Vec::new(),
        allow_instance_ids: Vec::new(),
        deny_device_retroactive: retroactive,
        deny_instance_retroactive: false,
    }
}

fn fingerprint_rollback(undone: &str, changes: &AppliedChanges) -> String {
    let body = serde_json::to_string(changes).unwrap_or_default();
    sha256_hex(format!("rustward-rollback-v1\n{undone}\n{body}").as_bytes())
}

fn fingerprint_legacy(owned: &BTreeMap<ListName, Vec<String>>) -> String {
    let body = serde_json::to_string(owned).unwrap_or_default();
    sha256_hex(format!("rustward-legacy-cleanup-v1\n{body}").as_bytes())
}

/// Entries in the store that RustWard did not add (shown as kept).
fn third_party_entries(
    current: &RestrictionsSnapshot,
    ours: Option<&AppliedChanges>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (list, state) in &current.lists {
        let added = ours.and_then(|c| c.added_entries.get(list));
        for (name, v) in &state.entries {
            if added.is_some_and(|a| a.contains_key(name)) {
                continue;
            }
            out.push(format!(
                "{}: {}",
                list.key_name(),
                v.as_text().unwrap_or_else(|| v.display())
            ));
        }
    }
    out
}

fn describe_all(before: &RestrictionsSnapshot, edit: &PlannedEdit) -> Vec<String> {
    let mut state = before.clone();
    let mut out = Vec::with_capacity(edit.ops.len());
    for op in &edit.ops {
        out.push(op.describe(&state));
        state = tx::simulate(&state, std::slice::from_ref(op));
    }
    out
}

fn bad(code: ErrorCode, en: impl Into<String>, tr: impl Into<String>) -> IpcError {
    IpcError::new(code, en).with_tr(tr)
}

/// What an execute will do, computed from the policy store as it is.
struct Computed {
    edit: PlannedEdit,
    changes: Option<AppliedChanges>,
    undoes: Option<String>,
    legacy: bool,
}

impl AppService {
    /// Windows edition and build support for writing this policy.
    pub(crate) fn policy_windows_support(&self) -> Result<(), TextTrEn> {
        if self.gpo_backend.is_some() {
            // An injected backend (tests) decides for itself.
            return Ok(());
        }
        let captured = self.capture_policy_unlocked().map_err(|e| TextTrEn {
            tr: format!("Windows sürüm bilgisi okunamadı: {e}"),
            en: format!("The Windows version could not be read: {e}"),
        })?;
        tx::windows_support(&captured.os).map_err(|(tr, en)| TextTrEn { tr, en })
    }

    fn require_policy_admin(&self, identity: &ClientIdentity) -> Result<(), IpcError> {
        if !identity.is_administrator || !identity.elevated {
            return Err(bad(
                ErrorCode::Unauthorized,
                "Windows policy can be changed only by an elevated Windows administrator",
                "Windows ilkesi yalnızca yükseltilmiş (yönetici olarak çalışan) bir Windows yöneticisi tarafından değiştirilebilir",
            ));
        }
        Ok(())
    }

    fn load_record(&self, operation_id: &str) -> Result<Option<(OperationRecord, bool)>, IpcError> {
        let g = self.lock()?;
        let row = g
            .store
            .policy_operation(operation_id)
            .map_err(storage_err)?;
        drop(g);
        row.map(|r| {
            serde_json::from_str::<OperationRecord>(&r.record_json)
                .map(|rec| (rec, r.is_active))
                .map_err(|e| {
                    IpcError::new(
                        ErrorCode::Internal,
                        format!("stored policy operation is unreadable: {e}"),
                    )
                })
        })
        .transpose()
    }

    fn active_record(&self) -> Result<Option<OperationRecord>, IpcError> {
        let g = self.lock()?;
        let row = g.store.active_policy_operation().map_err(storage_err)?;
        drop(g);
        row.map(|r| {
            serde_json::from_str::<OperationRecord>(&r.record_json).map_err(|e| {
                IpcError::new(
                    ErrorCode::Internal,
                    format!("stored policy operation is unreadable: {e}"),
                )
            })
        })
        .transpose()
    }

    fn save_record(&self, rec: &OperationRecord, is_active: bool) -> Result<(), IpcError> {
        let json = serde_json::to_string(rec).map_err(|e| {
            IpcError::new(ErrorCode::Internal, format!("policy operation record: {e}"))
        })?;
        let mut g = self.lock()?;
        g.store
            .save_policy_operation(&PolicyOperationRow {
                operation_id: rec.operation_id.clone(),
                kind: rec.kind.code().into(),
                outcome: rec.outcome.clone(),
                is_active,
                created_ms: rec.created_ms,
                updated_ms: rec.updated_ms,
                record_json: json,
            })
            .map_err(storage_err)
    }

    fn audit(
        &self,
        severity: Severity,
        kind: &str,
        message: String,
        details: serde_json::Value,
    ) -> Result<(), IpcError> {
        let mut g = self.lock()?;
        self.session_event(&mut g, severity, kind, message, details)
    }

    /// Entries an earlier RustWard version wrote (approved record), by list.
    fn legacy_owned(&self) -> Result<BTreeMap<ListName, Vec<String>>, IpcError> {
        let g = self.lock()?;
        let approved = g.store.approved_policy().ok().flatten();
        drop(g);
        let mut owned = BTreeMap::new();
        if let Some(a) = approved {
            if !a.deny_ids.is_empty() {
                owned.insert(ListName::DenyDeviceIds, a.deny_ids);
            }
            if !a.allow_ids.is_empty() {
                owned.insert(ListName::AllowDeviceIds, a.allow_ids);
            }
        }
        Ok(owned)
    }

    fn compute(
        &self,
        kind: PolicyOperationKind,
        current: &RestrictionsSnapshot,
        target: &PolicyTarget,
        active: Option<&OperationRecord>,
    ) -> Result<Computed, IpcError> {
        match kind {
            PolicyOperationKind::Apply => {
                let previous = active.and_then(|a| a.changes.as_ref());
                let (edit, changes) = tx::plan_reapply(current, previous, target);
                Ok(Computed {
                    edit,
                    changes: Some(changes),
                    undoes: active.map(|a| a.operation_id.clone()),
                    legacy: false,
                })
            }
            PolicyOperationKind::Rollback => {
                if let Some(a) = active
                    && let Some(changes) = a.changes.as_ref()
                {
                    return Ok(Computed {
                        edit: tx::plan_undo(current, changes),
                        changes: None,
                        undoes: Some(a.operation_id.clone()),
                        legacy: false,
                    });
                }
                let owned = self.legacy_owned()?;
                Ok(Computed {
                    edit: tx::plan_legacy_cleanup(current, &owned),
                    changes: None,
                    undoes: None,
                    legacy: true,
                })
            }
        }
    }

    fn fingerprint_for(
        kind: PolicyOperationKind,
        target: &PolicyTarget,
        plan: &CompoundPolicyPlanView,
        active: Option<&OperationRecord>,
        legacy: &BTreeMap<ListName, Vec<String>>,
    ) -> String {
        match kind {
            PolicyOperationKind::Apply => {
                target.fingerprint(plan.policy_version, &plan.compiled.revision_id)
            }
            PolicyOperationKind::Rollback => {
                match active.and_then(|a| a.changes.as_ref().map(|c| (a, c))) {
                    Some((a, c)) => fingerprint_rollback(&a.operation_id, c),
                    None => fingerprint_legacy(legacy),
                }
            }
        }
    }

    /// `PreparePolicyOperation`.
    pub(crate) fn prepare_policy_operation(
        &self,
        kind: PolicyOperationKind,
        retroactive: bool,
        expected_policy_version: u64,
        identity: &ClientIdentity,
        actor_override: Option<&str>,
    ) -> Result<PolicyOperationPreviewView, IpcError> {
        self.require_policy_admin(identity)?;
        let Some(backend) = self.policy_backend() else {
            return Err(bad(
                ErrorCode::Unavailable,
                "Windows policy can only be changed by the RustWard service on Windows; this backend has no Windows writer",
                "Windows ilkesi yalnızca Windows üzerinde çalışan RustWard hizmeti tarafından değiştirilebilir; bu arka uçta Windows yazıcısı yok",
            ));
        };
        let _ = self.refresh_inventory();
        let plan = self.get_compound_policy_plan()?;
        if plan.policy_version != expected_policy_version {
            return Err(bad(
                ErrorCode::Conflict,
                format!(
                    "policy version conflict: the screen shows {expected_policy_version}, the active policy is {}; reload",
                    plan.policy_version
                ),
                format!(
                    "Politika sürümü çakışması: ekranda {expected_policy_version}, etkin politika {}; sayfayı yenileyin",
                    plan.policy_version
                ),
            ));
        }
        let mode = {
            let g = self.lock()?;
            let v = Self::validated(&g.store)?;
            serde_json::to_value(v.policy.policy().mode)
                .ok()
                .and_then(|m| m.as_str().map(str::to_owned))
                .unwrap_or_default()
        };
        let support = self.policy_windows_support();
        let current = backend.read_policy_store().map_err(|e| {
            bad(
                ErrorCode::Unavailable,
                format!("the Local Group Policy store could not be read: {e}"),
                format!("Yerel Grup İlkesi deposu okunamadı: {e}"),
            )
        })?;
        let active = self.active_record()?;
        let legacy = self.legacy_owned()?;
        let target = match kind {
            PolicyOperationKind::Apply => target_from_plan(&plan, retroactive),
            PolicyOperationKind::Rollback => active
                .as_ref()
                .map(|a| a.target.clone())
                .unwrap_or_default(),
        };

        let mut blocked: Option<LocalizedText> = None;
        if kind == PolicyOperationKind::Apply {
            for id in ListName::ALL.iter().flat_map(|l| target.entries(*l)) {
                if let Err(e) = validate_hardware_id(id) {
                    blocked = Some(txt(
                        format!("Plandaki kimlik geçersiz: {id} ({e})"),
                        format!("Invalid identifier in the plan: {id} ({e})"),
                    ));
                }
            }
            if let Err(e) = self.refuse_internal_disk_matches(&target.deny_device_ids) {
                blocked = Some(txt(
                    format!("Dahili disk güvenliği: uygulama reddedildi — {e}"),
                    format!("Internal disk safety: application refused — {e}"),
                ));
            }
            if target.is_empty() && active.is_none() {
                blocked.get_or_insert_with(|| {
                    txt(
                        "Planda Windows'a yazılacak kural yok.",
                        "The plan has no rule to write to Windows.",
                    )
                });
            }
        }
        if let Err(t) = &support {
            blocked = Some(txt(t.tr.clone(), t.en.clone()));
        }

        let computed = self.compute(kind, &current, &target, active.as_ref())?;
        if kind == PolicyOperationKind::Rollback
            && computed.edit.ops.is_empty()
            && blocked.is_none()
        {
            blocked = Some(txt(
                "Geri alınacak RustWard değişikliği yok: Windows ilke deposunda RustWard'un yazdığı bir giriş bulunmuyor.",
                "Nothing to roll back: the Windows policy store holds no entry that RustWard wrote.",
            ));
        }
        let fingerprint = Self::fingerprint_for(kind, &target, &plan, active.as_ref(), &legacy);
        // Steps that net to no change (undo and re-add of an unchanged plan)
        // are not offered as a change.
        let nothing_to_do = computed.edit.ops.is_empty() || computed.edit.expected == current;
        let changes = describe_all(&current, &computed.edit);
        let now = self.clock.now_ms();
        let operation_id = generate_random_hex_token(16)
            .map_err(|e| IpcError::new(ErrorCode::Internal, e))?
            .to_string();
        let executable = blocked.is_none() && !nothing_to_do;
        let confirmation = if executable {
            generate_random_hex_token(32)
                .map_err(|e| IpcError::new(ErrorCode::Internal, e))?
                .to_string()
        } else {
            String::new()
        };
        if executable {
            let mut g = self.lock()?;
            g.pending_policy_ops.retain(|_, p| p.expires_ms > now);
            while g.pending_policy_ops.len() >= PENDING_LIMIT {
                let oldest = g
                    .pending_policy_ops
                    .iter()
                    .min_by_key(|(_, p)| p.created_ms)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        g.pending_policy_ops.remove(&k);
                    }
                    None => break,
                }
            }
            g.pending_policy_ops.insert(
                operation_id.clone(),
                PendingPolicyOp {
                    kind,
                    confirmation: confirmation.clone(),
                    fingerprint: fingerprint.clone(),
                    account: identity.account.clone(),
                    created_ms: now,
                    expires_ms: now + CONFIRMATION_TTL_MS,
                    retroactive,
                    policy_version: plan.policy_version,
                },
            );
        }
        let actor = actor_override.map_or_else(|| identity.actor(), str::to_owned);
        self.audit(
            Severity::Info,
            "policy_operation_prepared",
            format!(
                "{} prepared: {} steps, executable={executable}",
                kind.code(),
                changes.len()
            ),
            serde_json::json!({
                "operation_id": operation_id,
                "operation": kind.code(),
                "plan_fingerprint": fingerprint,
                "policy_version": plan.policy_version,
                "revision_id": plan.compiled.revision_id,
                "steps": changes,
                "actor_username": actor,
                "windows_account": identity.account,
                "elevated": identity.elevated,
                "blocked": blocked.as_ref().map(|b| b.en.clone()),
                "windows_changed": false,
            }),
        )?;

        let brands = |want: ConfiguredIntention| -> Vec<String> {
            plan.manufacturers
                .iter()
                .filter(|m| m.configured_intention == want)
                .map(|m| m.display_name.clone())
                .collect()
        };
        let backup_note = txt(
            "Uygulamadan önce kaydedilir: dokunulacak her değerin önceki türü ve verisi ya da yokluğu (RustWard veritabanında, kalıcı) ve Registry.pol dosyasının tam bir kopyası (SHA-256 ile).",
            "Saved before anything changes: the previous type and data, or absence, of every value that will be touched (in the RustWard database, durable) and a full copy of Registry.pol (with SHA-256).",
        );
        let mut warnings = vec![
            txt(
                "Aygıt yükleme kısıtlamaları Windows'un kendisi tarafından uygulanır. Reddedilen bir aygıt kurulamaz; 'geriye dönük' seçeneği açıksa zaten kurulu eşleşen aygıtlar da kaldırılır.",
                "Device installation restrictions are enforced by Windows itself. A denied device cannot be installed; with 'retroactive' on, already installed matching devices are removed as well.",
            ),
            txt(
                "Bu değişiklik ilk olarak bir sanal makinede denenmelidir. Bilinmeyen markalar bu ilkeyle engellenmez; yalnızca listedeki kimlikler engellenir.",
                "Try this change in a virtual machine first. Unknown brands are not blocked by this policy; only the listed identifiers are.",
            ),
        ];
        if !computed.edit.conflicts.is_empty() {
            warnings.push(txt(
                "Bazı değerler RustWard'dan sonra başka biri tarafından değiştirilmiş; bunlara dokunulmayacak (aşağıda).",
                "Some values were changed by someone else after RustWard; they will be left alone (listed below).",
            ));
        }
        if computed.legacy {
            warnings.push(txt(
                "Bu girişler önceki bir RustWard sürümü tarafından temel durum kaydedilmeden yazılmış. Yalnızca bu giriş satırları kaldırılır; bayrak değerlerine dokunulmaz.",
                "These entries were written by an earlier RustWard version without a recorded baseline. Only these entry lines are removed; flag values are left alone.",
            ));
        }

        Ok(PolicyOperationPreviewView {
            operation_id,
            kind,
            plan_fingerprint: fingerprint,
            confirmation,
            expires_at_ms: now + CONFIRMATION_TTL_MS,
            policy_version: plan.policy_version,
            revision_id: plan.compiled.revision_id.clone(),
            policy_mode: mode,
            allowed_brands: brands(ConfiguredIntention::Allowed),
            denied_brands: brands(ConfiguredIntention::ExplicitDeny),
            target: target_view(&target),
            current_store: store_view("policy_store", &current),
            changes,
            third_party_kept: third_party_entries(
                &current,
                active.as_ref().and_then(|a| a.changes.as_ref()),
            ),
            conflicts: computed.edit.conflicts.clone(),
            internal_disk_exclusions: plan
                .internal_disk_exclusions
                .iter()
                .map(|e| format!("{} ({})", e.deny_id, e.disk_name))
                .collect(),
            baseline: backup_note,
            warnings,
            windows_supported: support.is_ok(),
            windows_support_reason: support.err().map(|t| txt(t.tr, t.en)),
            blocked_reason: blocked,
            nothing_to_do,
            undoes_operation_id: computed.undoes,
        })
    }

    fn refuse_execute(
        &self,
        operation_id: &str,
        identity: &ClientIdentity,
        reason: &str,
        err: IpcError,
    ) -> IpcError {
        let _ = self.audit(
            Severity::Warning,
            "policy_operation_refused",
            format!("policy operation {operation_id} refused: {reason}"),
            serde_json::json!({
                "operation_id": operation_id,
                "reason": reason,
                "windows_account": identity.account,
                "elevated": identity.elevated,
                "windows_changed": false,
            }),
        );
        err
    }

    /// `ExecutePolicyOperation`.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn execute_policy_operation(
        &self,
        operation_id: &str,
        confirmation: &str,
        identity: &ClientIdentity,
        actor_override: Option<&str>,
    ) -> Result<PolicyOperationView, IpcError> {
        self.require_policy_admin(identity)?;
        let now = self.clock.now_ms();
        // One use only: the prepared operation is removed whatever happens next.
        let pending = {
            let mut g = self.lock()?;
            g.pending_policy_ops.remove(operation_id)
        };
        let Some(pending) = pending else {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "unknown_or_used",
                bad(
                    ErrorCode::NotFound,
                    "no prepared policy operation with this id: it was already used, expired, or the service restarted; prepare it again",
                    "Bu kimlikle hazırlanmış bir ilke işlemi yok: kullanılmış, süresi dolmuş ya da hizmet yeniden başlamış olabilir; yeniden hazırlayın",
                ),
            ));
        };
        if pending.expires_ms <= now {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "expired",
                bad(
                    ErrorCode::Conflict,
                    "the confirmation expired; prepare the operation again",
                    "Onayın süresi doldu; işlemi yeniden hazırlayın",
                ),
            ));
        }
        if pending.account != identity.account {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "other_account",
                bad(
                    ErrorCode::Unauthorized,
                    "the operation was prepared by another Windows account",
                    "İşlem başka bir Windows hesabı tarafından hazırlandı",
                ),
            ));
        }
        if !constant_time_str_eq(&pending.confirmation, confirmation) {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "confirmation_mismatch",
                bad(
                    ErrorCode::Unauthorized,
                    "the confirmation does not match this operation",
                    "Onay bu işleme ait değil",
                ),
            ));
        }
        let Some(backend) = self.policy_backend() else {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "no_backend",
                bad(
                    ErrorCode::Unavailable,
                    "no Windows writer is available in this mode",
                    "Bu modda Windows yazıcısı yok",
                ),
            ));
        };
        if let Err(t) = self.policy_windows_support() {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "unsupported_windows",
                IpcError::new(ErrorCode::NotSupported, t.en).with_tr(t.tr),
            ));
        }

        // The plan must still be the one the administrator confirmed.
        let _ = self.refresh_inventory();
        let plan = self.get_compound_policy_plan()?;
        let active = self.active_record()?;
        let legacy = self.legacy_owned()?;
        let target = match pending.kind {
            PolicyOperationKind::Apply => target_from_plan(&plan, pending.retroactive),
            PolicyOperationKind::Rollback => active
                .as_ref()
                .map(|a| a.target.clone())
                .unwrap_or_default(),
        };
        let fingerprint =
            Self::fingerprint_for(pending.kind, &target, &plan, active.as_ref(), &legacy);
        if fingerprint != pending.fingerprint
            || (pending.kind == PolicyOperationKind::Apply
                && plan.policy_version != pending.policy_version)
        {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "plan_changed",
                bad(
                    ErrorCode::Conflict,
                    "the plan or the operation in force changed after it was shown; nothing was changed; prepare it again",
                    "Plan ya da yürürlükteki işlem gösterildikten sonra değişti; hiçbir şey değiştirilmedi; yeniden hazırlayın",
                ),
            ));
        }
        if pending.kind == PolicyOperationKind::Apply
            && let Err(e) = self.refuse_internal_disk_matches(&target.deny_device_ids)
        {
            return Err(self.refuse_execute(
                operation_id,
                identity,
                "internal_disk",
                bad(
                    ErrorCode::ValidationFailed,
                    format!("refused: {e}"),
                    format!("Reddedildi (dahili disk güvenliği): {e}"),
                ),
            ));
        }

        // Durable backup of Registry.pol before anything changes.
        let backup_dir = self.config.backup_dir.clone().ok_or_else(|| {
            self.refuse_execute(
                operation_id,
                identity,
                "no_backup_location",
                bad(
                    ErrorCode::NotSupported,
                    "no durable location for the policy backup is configured; nothing was changed",
                    "İlke yedeği için kalıcı bir konum yapılandırılmamış; hiçbir şey değiştirilmedi",
                ),
            )
        })?;
        let pol = backend.registry_pol_bytes().map_err(|e| {
            self.refuse_execute(
                operation_id,
                identity,
                "backup_failed",
                bad(
                    ErrorCode::Internal,
                    format!("Registry.pol could not be backed up; nothing was changed: {e}"),
                    format!("Registry.pol yedeklenemedi; hiçbir şey değiştirilmedi: {e}"),
                ),
            )
        })?;
        let (backup_name, backup_sha) = match &pol {
            Some(bytes) => {
                let dir = backup_dir.join("policy-operations");
                let name = format!("{operation_id}.registry.pol");
                std::fs::create_dir_all(&dir)
                    .and_then(|()| std::fs::write(dir.join(&name), bytes))
                    .map_err(|e| {
                        self.refuse_execute(
                            operation_id,
                            identity,
                            "backup_failed",
                            bad(
                                ErrorCode::Internal,
                                format!("the Registry.pol backup could not be written; nothing was changed: {e}"),
                                format!("Registry.pol yedeği yazılamadı; hiçbir şey değiştirilmedi: {e}"),
                            ),
                        )
                    })?;
                (Some(name), Some(sha256_hex(bytes)))
            }
            None => (None, None),
        };

        let actor = actor_override.map_or_else(|| identity.actor(), str::to_owned);
        let mut rec = OperationRecord {
            operation_id: operation_id.to_owned(),
            kind: pending.kind,
            outcome: "writing".into(),
            created_ms: now,
            updated_ms: now,
            plan_fingerprint: fingerprint.clone(),
            policy_version: plan.policy_version,
            revision_id: plan.compiled.revision_id.clone(),
            actor: actor.clone(),
            windows_account: identity.account.clone(),
            windows_sid: identity.sid.clone(),
            elevated: identity.elevated,
            request_origin: format!("{:?}", identity.source),
            confirmed_by_user: true,
            target: target.clone(),
            changes: None,
            undoes_operation_id: None,
            legacy_cleanup: false,
            planned_steps: Vec::new(),
            conflicts: Vec::new(),
            expected_after: None,
            store_after: None,
            registry_pol_existed: pol.is_some(),
            registry_pol_backup: backup_name,
            registry_pol_backup_sha256: backup_sha,
            store_verified: false,
            windows_verified: false,
            windows_differences: Vec::new(),
            windows_state: None,
            last_verified_ms: None,
            verify_deadline_ms: now + VERIFY_WINDOW_MS,
            failure_stage: None,
            failure_error: None,
            rollback_detail: Vec::new(),
            rescan_done: false,
        };
        self.save_record(&rec, false)?;
        self.audit(
            Severity::Warning,
            "policy_operation_started",
            format!("{} {operation_id} started by {actor}", pending.kind.code()),
            serde_json::json!({
                "operation_id": operation_id,
                "operation": pending.kind.code(),
                "plan_fingerprint": fingerprint,
                "policy_version": plan.policy_version,
                "revision_id": plan.compiled.revision_id,
                "user_confirmed": true,
                "actor_username": actor,
                "windows_account": identity.account,
                "elevated": identity.elevated,
                "request_origin": rec.request_origin,
                "registry_pol_backup": rec.registry_pol_backup,
                "registry_pol_backup_sha256": rec.registry_pol_backup_sha256,
                "undoes_operation_id": active.as_ref().map(|a| a.operation_id.clone()),
            }),
        )?;

        // Compute the edit from exactly the state the writer opened, and
        // persist the baseline before any step runs.
        let mut persisted: Option<OperationRecord> = None;
        let mut closure = |current: &RestrictionsSnapshot| -> Result<PlannedEdit, String> {
            let computed = self
                .compute(pending.kind, current, &target, active.as_ref())
                .map_err(|e| e.message)?;
            let mut r = rec.clone();
            r.changes = computed.changes.clone();
            r.undoes_operation_id = computed.undoes.clone();
            r.legacy_cleanup = computed.legacy;
            r.planned_steps = describe_all(current, &computed.edit);
            r.conflicts = computed.edit.conflicts.clone();
            r.expected_after = Some(computed.edit.expected.clone());
            r.updated_ms = self.clock.now_ms();
            self.save_record(&r, false).map_err(|e| e.message)?;
            persisted = Some(r);
            Ok(computed.edit)
        };
        let result = backend.execute_transaction(&mut closure);
        if let Some(p) = persisted {
            rec = p;
        }
        rec.updated_ms = self.clock.now_ms();

        match result {
            Ok(report) => {
                rec.store_verified = true;
                rec.store_after = Some(report.after.clone());
                rec.outcome = match pending.kind {
                    PolicyOperationKind::Apply => "applied_verification_pending",
                    PolicyOperationKind::Rollback => "rolled_back_verification_pending",
                }
                .into();
                match pending.kind {
                    PolicyOperationKind::Apply => {
                        self.save_record(&rec, true)?;
                        let mut g = self.lock()?;
                        let v = Self::validated(&g.store)?;
                        let _ = g.store.save_approved_policy(&ApprovedPolicyRecord {
                            policy_version: plan.policy_version,
                            revision_id: plan.compiled.revision_id.clone(),
                            catalog_version: v.catalog.catalog().catalog_version.clone(),
                            deny_ids: target.deny_device_ids.clone(),
                            allow_ids: target.allow_device_ids.clone(),
                            third_party_denies: Vec::new(),
                            retroactive: target.deny_device_retroactive,
                            auto_reconcile: false,
                            approved_by: actor.clone(),
                            approved_ms: now,
                        });
                    }
                    PolicyOperationKind::Rollback => {
                        self.save_record(&rec, false)?;
                        if let Some(mut undone) = active.clone() {
                            undone.updated_ms = rec.updated_ms;
                            self.save_record(&undone, false)?;
                        }
                        let mut g = self.lock()?;
                        let _ = g.store.clear_approved_policy();
                    }
                }
                self.audit(
                    Severity::Info,
                    "policy_operation_store_verified",
                    format!(
                        "{} {operation_id}: {} steps saved to the Local Group Policy store and read back",
                        pending.kind.code(),
                        report.ops_applied
                    ),
                    serde_json::json!({
                        "operation_id": operation_id,
                        "operation": pending.kind.code(),
                        "steps": rec.planned_steps,
                        "conflicts": rec.conflicts,
                        "store_verified": true,
                        "windows_verified": false,
                        "actor_username": actor,
                        "windows_account": identity.account,
                    }),
                )?;
                backend.trigger_refresh();
                // One immediate look; the screen keeps verifying.
                self.verify_record(&mut rec, backend)?;
            }
            Err(f) => {
                rec.failure_stage = Some(f.stage.into());
                rec.failure_error = Some(f.error.clone());
                rec.rollback_detail = f.rollback_detail.clone();
                rec.outcome = if !f.store_changed {
                    "failed_nothing_changed"
                } else if f.rollback_succeeded == Some(true) {
                    "failed_rolled_back"
                } else {
                    "failed_rollback_incomplete"
                }
                .into();
                self.save_record(&rec, false)?;
                self.audit(
                    Severity::Critical,
                    "policy_operation_failed",
                    format!(
                        "{} {operation_id} failed at {}: {}",
                        pending.kind.code(),
                        f.stage,
                        f.error
                    ),
                    serde_json::json!({
                        "operation_id": operation_id,
                        "operation": pending.kind.code(),
                        "stage": f.stage,
                        "error": f.error,
                        "store_changed": f.store_changed,
                        "rollback_succeeded": f.rollback_succeeded,
                        "rollback_detail": f.rollback_detail,
                        "outcome": rec.outcome,
                        "actor_username": actor,
                        "windows_account": identity.account,
                    }),
                )?;
                if f.store_changed && f.rollback_succeeded == Some(true) {
                    backend.trigger_refresh();
                }
            }
        }
        let is_active = pending.kind == PolicyOperationKind::Apply && rec.store_verified;
        Ok(self.view(&rec, is_active))
    }

    /// One read of the effective registry for an executed operation.
    fn verify_record(
        &self,
        rec: &mut OperationRecord,
        backend: &dyn super::GpoBackend,
    ) -> Result<(), IpcError> {
        let verifiable = matches!(
            rec.outcome.as_str(),
            "applied_verification_pending"
                | "applied_verification_incomplete"
                | "applied_verified"
                | "rolled_back_verification_pending"
                | "rolled_back_verification_incomplete"
                | "rolled_back_verified"
        );
        let Some(expected) = rec.expected_after.clone().filter(|_| verifiable) else {
            return Ok(());
        };
        let now = self.clock.now_ms();
        let effective = backend.read_effective_policy();
        let previous = rec.outcome.clone();
        let is_apply = rec.kind == PolicyOperationKind::Apply;
        match effective {
            Ok(eff) => {
                let diffs = tx::differences(&expected, &eff);
                rec.windows_state = Some(eff);
                rec.windows_differences = diffs.clone();
                rec.windows_verified = diffs.is_empty();
                rec.outcome = match (is_apply, diffs.is_empty(), now > rec.verify_deadline_ms) {
                    (true, true, _) => "applied_verified",
                    (true, false, false) => "applied_verification_pending",
                    (true, false, true) => "applied_verification_incomplete",
                    (false, true, _) => "rolled_back_verified",
                    (false, false, false) => "rolled_back_verification_pending",
                    (false, false, true) => "rolled_back_verification_incomplete",
                }
                .into();
            }
            Err(e) => {
                rec.windows_verified = false;
                rec.windows_differences =
                    vec![format!("the effective registry could not be read: {e}")];
                if now > rec.verify_deadline_ms {
                    rec.outcome = if is_apply {
                        "applied_verification_incomplete"
                    } else {
                        "rolled_back_verification_incomplete"
                    }
                    .into();
                }
            }
        }
        rec.last_verified_ms = Some(now);
        rec.updated_ms = now;
        if rec.windows_verified && !rec.rescan_done {
            // Let Plug and Play re-evaluate connected devices under the new policy.
            backend.trigger_rescan();
            rec.rescan_done = true;
        }
        let is_active = {
            let g = self.lock()?;
            g.store
                .active_policy_operation()
                .map_err(storage_err)?
                .is_some_and(|r| r.operation_id == rec.operation_id)
        };
        self.save_record(rec, is_active)?;
        if rec.outcome != previous {
            let (severity, kind) = if rec.windows_verified {
                (Severity::Info, "policy_operation_windows_verified")
            } else if rec.outcome.ends_with("incomplete") {
                (
                    Severity::Warning,
                    "policy_operation_verification_incomplete",
                )
            } else {
                (Severity::Info, "policy_operation_verification_pending")
            };
            self.audit(
                severity,
                kind,
                format!("{} {}: {}", rec.kind.code(), rec.operation_id, rec.outcome),
                serde_json::json!({
                    "operation_id": rec.operation_id,
                    "operation": rec.kind.code(),
                    "outcome": rec.outcome,
                    "windows_verified": rec.windows_verified,
                    "differences": rec.windows_differences,
                    "evidence": "effective_registry_read_back",
                }),
            )?;
        }
        Ok(())
    }

    /// `VerifyPolicyOperation`.
    pub(crate) fn verify_policy_operation(
        &self,
        operation_id: &str,
        identity: &ClientIdentity,
    ) -> Result<PolicyOperationView, IpcError> {
        self.require_policy_admin(identity)?;
        let Some((mut rec, is_active)) = self.load_record(operation_id)? else {
            return Err(bad(
                ErrorCode::NotFound,
                "no policy operation with this id",
                "Bu kimlikle bir ilke işlemi yok",
            ));
        };
        if let Some(backend) = self.policy_backend() {
            self.verify_record(&mut rec, backend)?;
        }
        let is_active = is_active
            || self
                .active_record()?
                .is_some_and(|a| a.operation_id == rec.operation_id);
        Ok(self.view(&rec, is_active))
    }

    /// `GetPolicyOperationStatus`.
    pub(crate) fn policy_operation_status(&self) -> Result<PolicyOperationStatusView, IpcError> {
        let (latest, active_row) = {
            let g = self.lock()?;
            (
                g.store.latest_policy_operation().map_err(storage_err)?,
                g.store.active_policy_operation().map_err(storage_err)?,
            )
        };
        let parse = |row: Option<PolicyOperationRow>| -> Option<(OperationRecord, bool)> {
            row.and_then(|r| {
                serde_json::from_str::<OperationRecord>(&r.record_json)
                    .ok()
                    .map(|rec| (rec, r.is_active))
            })
        };
        let latest = parse(latest);
        let active = parse(active_row);
        let legacy: Vec<String> = if active.is_none() {
            self.legacy_owned()?
                .into_iter()
                .flat_map(|(l, ids)| {
                    ids.into_iter()
                        .map(move |i| format!("{}: {i}", l.key_name()))
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(PolicyOperationStatusView {
            latest: latest.map(|(r, a)| self.view(&r, a)),
            rollback_available: active.is_some() || !legacy.is_empty(),
            active: active.map(|(r, a)| self.view(&r, a)),
            legacy_entries: legacy,
        })
    }

    fn view(&self, r: &OperationRecord, is_active: bool) -> PolicyOperationView {
        let _ = self;
        PolicyOperationView {
            operation_id: r.operation_id.clone(),
            kind: r.kind,
            outcome: r.outcome.clone(),
            message: outcome_message(r),
            created_ms: r.created_ms,
            updated_ms: r.updated_ms,
            plan_fingerprint: r.plan_fingerprint.clone(),
            actor: r.actor.clone(),
            windows_account: r.windows_account.clone(),
            elevated: r.elevated,
            registry_pol_backup: r.registry_pol_backup.clone(),
            registry_pol_backup_sha256: r.registry_pol_backup_sha256.clone(),
            changes_applied: if r.store_verified {
                r.planned_steps.clone()
            } else {
                Vec::new()
            },
            conflicts: r.conflicts.clone(),
            store_verified: r.store_verified,
            windows_verified: r.windows_verified,
            windows_differences: r.windows_differences.clone(),
            last_verified_ms: r.last_verified_ms,
            verify_deadline_ms: r.verify_deadline_ms,
            failure_stage: r.failure_stage.clone(),
            rollback_detail: r.rollback_detail.clone(),
            undoes_operation_id: r.undoes_operation_id.clone(),
            is_active,
            windows_state: r
                .windows_state
                .as_ref()
                .map(|s| store_view("effective_registry", s)),
        }
    }
}
