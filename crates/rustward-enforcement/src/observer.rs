//! Read-only Windows enforcement observer.
//!
//! Correlates, for every USB storage device in an inventory snapshot:
//! the *live* Device Installation Restriction policy (as captured from the
//! registry), the device's hardware identifiers, its Device Manager problem
//! code and presence, and RustWard's own (simulated) manufacturer decision.
//!
//! It never writes anything and never claims more than the evidence shows:
//! - a configured policy alone is [`ObservedState::WindowsRuleConfigured`],
//!   not a denial;
//! - `CM_PROB_NOT_CONFIGURED` (Code 1) alone is never a verified policy denial;
//! - Code 28 (`CM_PROB_FAILED_INSTALL`) on a connected device whose hardware IDs
//!   match a live prevent rule—corroborated by SetupAPI `0xE0000248` when the
//!   SetupAPI log is readable—is [`ObservedState::WindowsInstallDenied`];
//!   read/write paths are still [`ObservedState::WindowsAccessNotVerified`];
//! - a disconnected device is never reported as blocked;
//! - an earlier recorded denial whose evidence is gone is history, not a
//!   current block.

use serde::{Deserialize, Serialize};

use rustward_core::catalog::ValidatedCatalog;
use rustward_core::classify::DeviceCategory;
use rustward_core::device::{DeviceRecord, DeviceSnapshot, SnapshotIndex};
use rustward_core::evaluate::{Decision, DecisionReason, Verdict, evaluate_snapshot};
use rustward_core::policy::ValidatedPolicy;

use crate::assessment::{DeviceAssessment, WindowsInput, assess};
use crate::policy_eval::{InstallOutcome, evaluate_install};
use crate::policy_inspect::{CapturedPolicy, SetupApiDenialRecord};
use crate::policy_state::PolicySnapshot;

/// `CM_PROB_NOT_CONFIGURED`: seen right after a retroactive removal.
pub const CM_PROB_NOT_CONFIGURED: u32 = 1;
/// `CM_PROB_FAILED_INSTALL`: "drivers not installed"; seen on reconnect.
pub const CM_PROB_FAILED_INSTALL: u32 = 28;

/// Observer states. Several can apply to one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservedState {
    /// RustWard's manufacturer policy denies the device (simulation only).
    SimulatedDeny,
    /// No live Windows rule prevents this device.
    NoWindowsRestriction,
    /// A live Windows prevent rule matches the device, but no device-level
    /// denial is observed (installed earlier, or not connected).
    WindowsRuleConfigured,
    /// Connected, a live prevent rule matches, and Windows reports the
    /// installation as not done (Code 1 or 28).
    WindowsInstallDenied,
    /// Read/write denial was not tested directly.
    WindowsAccessNotVerified,
    /// Presence or install state cannot be established (e.g. disconnected).
    StatusUnknown,
    /// A Windows restriction policy exists and disagrees with RustWard.
    PolicyMismatch,
}

/// How strong the evidence of a denial is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLevel {
    /// No Windows-side denial evidence.
    None,
    /// A live rule matches; the device was not observed denied.
    PolicyOnly,
    /// Windows refused the installation of the connected device (no disk
    /// driver, therefore no disk or volume object). Read/write paths were
    /// not tested directly.
    InstallDenied,
}

/// An earlier recorded denial (from the audit trail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalDenial {
    /// When it was observed (UTC ms).
    pub observed_ms: i64,
    /// Problem code then.
    pub problem_code: u32,
    /// Matching rule entry then.
    pub rule_entry: String,
}

/// One observed USB storage device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedDevice {
    /// Instance ID (the caller masks it before showing it).
    pub instance_id: String,
    /// Friendly name or description.
    pub name: String,
    /// USB VID:PID of the USB ancestor, e.g. `0951:1666`.
    pub vid_pid: Option<String>,
    /// INQUIRY vendor field as reported by the device (unauthenticated).
    pub reported_vendor: Option<String>,
    /// INQUIRY product field.
    pub reported_product: Option<String>,
    /// Most specific hardware ID (first entry).
    pub hardware_id: Option<String>,
    /// RustWard verdict: `allow`, `deny`, `not_applicable`.
    pub rustward_verdict: String,
    /// RustWard reason code.
    pub rustward_reason: String,
    /// Outcome of the *live* Windows policy for a new installation.
    pub windows_rule: InstallOutcome,
    /// Connected at inventory time.
    pub present: Option<bool>,
    /// Device Manager problem code.
    pub problem_code: Option<u32>,
    /// A driver service is recorded and no "not installed" problem.
    pub driver_installed: Option<bool>,
    /// All applicable states.
    pub states: Vec<ObservedState>,
    /// Evidence level of a *current* denial.
    pub evidence: EvidenceLevel,
    /// Turkish labels for the three UI lines.
    pub label_rustward_tr: String,
    /// "Windows politikası: …".
    pub label_policy_tr: String,
    /// "Gerçek cihaz durumu: …".
    pub label_status_tr: String,
    /// Explanation of the correlation and any discrepancy (Turkish).
    pub explanation_tr: String,
    /// Earlier recorded denial that is no longer current.
    pub history: Option<HistoricalDenial>,
    /// Phase 6 default-deny assessment (policy category, identity
    /// confidence, enforcement category).
    #[serde(default)]
    pub assessment: Option<DeviceAssessment>,
    /// True when SetupAPI `0xE0000248` active policy prohibition matched this
    /// device (or its USB/Disk ancestor/container sibling).
    #[serde(default)]
    pub setupapi_verified: bool,
    /// SetupAPI section start timestamp for the active `0xE0000248` entry, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setupapi_section_start: Option<String>,
    /// SetupAPI error detail line for the active `0xE0000248` entry, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setupapi_error_detail: Option<String>,
}

/// The whole observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Policy capture time (UTC ms).
    pub policy_captured_ms: i64,
    /// The Restrictions key exists.
    pub policy_key_present: bool,
    /// Any Device Installation Restriction rule is configured.
    pub windows_restrictions_configured: bool,
    /// Devices (USB storage only).
    pub devices: Vec<ObservedDevice>,
}

impl Observation {
    /// Devices whose installation Windows currently denies.
    pub fn currently_denied(&self) -> impl Iterator<Item = &ObservedDevice> {
        self.devices
            .iter()
            .filter(|d| d.evidence == EvidenceLevel::InstallDenied)
    }
}

const LISTS: [&str; 8] = [
    "DenyDeviceIDs",
    "AllowDeviceIDs",
    "DenyInstanceIDs",
    "AllowInstanceIDs",
    "DenyDeviceClasses",
    "AllowDeviceClasses",
    "DenyRemovableDevices",
    "DenyUnspecified",
];

/// Any restriction toggle is set to 1.
#[must_use]
pub fn restrictions_configured(policy: &PolicySnapshot) -> bool {
    LISTS.iter().any(|n| policy.dword(n) == Some(1))
}

fn reason_code(r: &DecisionReason) -> &'static str {
    match r {
        DecisionReason::BrandAllowed { .. } => "brand_allowed",
        DecisionReason::BrandDenied { .. } => "brand_denied",
        DecisionReason::BrandNotAllowed { .. } => "brand_not_allowed",
        DecisionReason::ConflictingIdentifiers { .. } => "conflicting_identifiers",
        DecisionReason::UnknownManufacturer { .. } => "unknown_manufacturer",
        DecisionReason::GenericVendorIdentity { .. } => "generic_vendor_identity",
        DecisionReason::MissingEnforceableIdentity => "missing_enforceable_identity",
        DecisionReason::ScopeDecisionPending => "scope_decision_pending",
        DecisionReason::NotInScope => "not_in_scope",
    }
}

fn verdict_code(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
        Verdict::NotApplicable => "not_applicable",
    }
}

fn is_usb_storage(d: &Decision) -> bool {
    matches!(
        d.classification.category,
        DeviceCategory::UsbStorageDisk { .. } | DeviceCategory::UsbStorageOtherType { .. }
    )
}

fn device_name(r: &DeviceRecord) -> String {
    r.friendly_name
        .clone()
        .or_else(|| r.description.clone())
        .unwrap_or_else(|| r.instance_id.clone())
}

fn driver_installed(r: &DeviceRecord) -> Option<bool> {
    if !r.drive_letters.is_empty()
        || !r.volume_paths.is_empty()
        || r.service.as_deref().is_some_and(|s| !s.trim().is_empty())
    {
        return Some(true);
    }
    match r.problem_code {
        Some(CM_PROB_NOT_CONFIGURED | CM_PROB_FAILED_INSTALL) => Some(false),
        _ => None,
    }
}

fn device_is_storage_service(service: Option<&str>) -> bool {
    let Some(svc) = service.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    svc.eq_ignore_ascii_case("disk")
        || svc.eq_ignore_ascii_case("partmgr")
        || svc.eq_ignore_ascii_case("volume")
        || svc.eq_ignore_ascii_case("usbstor")
        || svc.eq_ignore_ascii_case("uaspstor")
        || svc.eq_ignore_ascii_case("cdrom")
}

/// Returns `true` when `record` or any correlated descendant/sibling in the same
/// physical USB/container storage subtree shows an active storage driver or mounted volume.
pub(crate) fn correlated_storage_accessible(
    record: &DeviceRecord,
    index: Option<&SnapshotIndex<'_>>,
) -> bool {
    if !record.drive_letters.is_empty()
        || !record.volume_paths.is_empty()
        || device_is_storage_service(record.service.as_deref())
    {
        return true;
    }
    let Some(idx) = index else {
        return false;
    };
    let rec_cid = non_zero_container_id(record.container_id.as_deref());
    let rec_usb_parent = record
        .parent_instance_id
        .as_deref()
        .filter(|p| p.to_ascii_uppercase().starts_with("USB\\VID_"));

    for other in &idx.snapshot().devices {
        if other.instance_id.eq_ignore_ascii_case(&record.instance_id) {
            continue;
        }
        let is_ancestor = idx
            .ancestors(record)
            .iter()
            .any(|a| a.instance_id.eq_ignore_ascii_case(&other.instance_id));
        let is_descendant = idx
            .ancestors(other)
            .iter()
            .any(|a| a.instance_id.eq_ignore_ascii_case(&record.instance_id));
        let same_container = rec_cid.is_some_and(|cid| {
            non_zero_container_id(other.container_id.as_deref())
                .is_some_and(|oc| oc.eq_ignore_ascii_case(cid))
        });
        let same_usb_parent = rec_usb_parent.is_some_and(|p| {
            other
                .parent_instance_id
                .as_deref()
                .is_some_and(|op| op.eq_ignore_ascii_case(p))
        });

        if !(is_ancestor || is_descendant || same_container || same_usb_parent) {
            continue;
        }
        if !other.drive_letters.is_empty() || !other.volume_paths.is_empty() {
            return true;
        }
        // Only non-ancestor siblings/descendants (such as UASP SCSI\Disk children or extra LUNs)
        // having an active disk/volume/storage driver contradicts a claimed device block;
        // a USB\VID_ parent holding USBSTOR/UASPStor while its child DiskDrive has Code 28 is normal.
        if !is_ancestor
            && other.present == Some(true)
            && other.problem_code != Some(CM_PROB_FAILED_INSTALL)
            && device_is_storage_service(other.service.as_deref())
        {
            return true;
        }
    }
    false
}

/// Observe one device without SetupAPI correlation metadata.
#[must_use]
pub fn observe_device(
    record: &DeviceRecord,
    decision: &Decision,
    live: &PolicySnapshot,
    restrictions: bool,
) -> ObservedDevice {
    observe_device_with_context(record, decision, live, restrictions, false, None, None)
}

fn observe_device_with_context(
    record: &DeviceRecord,
    decision: &Decision,
    live: &PolicySnapshot,
    restrictions: bool,
    setupapi_log_readable: bool,
    setupapi_match: Option<&SetupApiDenialRecord>,
    index: Option<&SnapshotIndex<'_>>,
) -> ObservedDevice {
    let windows_rule = evaluate_install(live, record);
    let prevented = matches!(windows_rule, InstallOutcome::Prevented { .. });
    let present = record.present;
    let installed = driver_installed(record);
    let failed_install_code = record.problem_code == Some(CM_PROB_FAILED_INSTALL);
    let not_configured_code = record.problem_code == Some(CM_PROB_NOT_CONFIGURED);
    let storage_accessible = correlated_storage_accessible(record, index);
    let setupapi_verified = setupapi_log_readable && setupapi_match.is_some();
    let verified_install_denied = prevented
        && failed_install_code
        && installed != Some(true)
        && !storage_accessible
        && setupapi_verified;
    let rw_deny = decision.verdict == Verdict::Deny;

    let mut states = Vec::new();
    if rw_deny {
        states.push(ObservedState::SimulatedDeny);
    }
    let evidence;
    let label_status_tr;
    let mut notes: Vec<&str> = Vec::new();
    if present != Some(true) {
        // Disconnected: never a block.
        states.push(ObservedState::StatusUnknown);
        evidence = if prevented {
            EvidenceLevel::PolicyOnly
        } else {
            EvidenceLevel::None
        };
        label_status_tr = "Bağlı değil (engelli sayılmaz)".to_string();
        notes.push("Cihaz şu anda bağlı değil; bağlı olmayan bir cihaz engellenmiş sayılmaz.");
    } else if verified_install_denied {
        states.push(ObservedState::WindowsInstallDenied);
        states.push(ObservedState::WindowsAccessNotVerified);
        evidence = EvidenceLevel::InstallDenied;
        label_status_tr = format!(
            "Windows kurulumu engelledi (Kod {})",
            CM_PROB_FAILED_INSTALL
        );
        if setupapi_verified {
            notes
                .push("SetupAPI günlüğünde güncel 0xE0000248 sistem politikası engeli doğrulandı.");
        }
        notes.push(
            "Windows bu cihazın sürücü kurulumunu reddetti; disk ve birim nesnesi oluşmaz. Okuma/yazma yolları ayrıca test edilmedi.",
        );
    } else if prevented && failed_install_code && storage_accessible {
        states.push(ObservedState::StatusUnknown);
        evidence = EvidenceLevel::PolicyOnly;
        label_status_tr =
            "Kod 28 bildirildi ancak etkin sürücü/birim erişilebilir görünüyor — engelleme doğrulanmadı"
                .to_string();
        notes.push("Cihaz Kod 28 ve eşleşen politika kuralı bildirse de aktif depolama sürücüsü veya takılı birim/sürücü harfi mevcut olduğundan engelleme doğrulanmadı.");
    } else if prevented && failed_install_code {
        states.push(ObservedState::StatusUnknown);
        evidence = EvidenceLevel::PolicyOnly;
        label_status_tr = if setupapi_log_readable {
            "Kurulum başarısız (Kod 28) — SetupAPI 0xE0000248 doğrulanmadı".to_string()
        } else {
            "Kurulum başarısız (Kod 28) — SetupAPI günlüğü okunamadı, engel doğrulanmadı"
                .to_string()
        };
        notes.push("Windows Kod 28 bildiriyor ve politika kuralı eşleşiyor; ancak SetupAPI günlüğü okunamıyor veya güncel 0xE0000248 sistem politikası engeli doğrulanmadığı için doğrulanmış engelleme bildirimi üretilmedi.");
    } else if prevented && not_configured_code {
        // CM_PROB_NOT_CONFIGURED (1) alone NEVER counts as verified policy denial.
        states.push(ObservedState::StatusUnknown);
        evidence = EvidenceLevel::PolicyOnly;
        label_status_tr =
            "Sürücü henüz yapılandırılmadı (Kod 1) — politika engeli doğrulanmadı".to_string();
        notes.push("Windows Kod 1 (CM_PROB_NOT_CONFIGURED) bildiriyor; bu durum tek başına sistem politikası engeli kanıtı değildir ve doğrulanmış engelleme bildirimi tetiklemez.");
    } else if failed_install_code || not_configured_code {
        // A failed install without a matching live rule: not our evidence.
        states.push(ObservedState::StatusUnknown);
        evidence = EvidenceLevel::None;
        label_status_tr = format!(
            "Kurulum sorunu (Kod {}), eşleşen kural yok",
            record.problem_code.unwrap_or_default()
        );
        notes.push("Windows bir kurulum sorunu bildiriyor ama hiçbir canlı kısıtlama kuralı bu cihazla eşleşmiyor; sebep başka olabilir.");
    } else if installed == Some(true) {
        evidence = if prevented {
            EvidenceLevel::PolicyOnly
        } else {
            EvidenceLevel::None
        };
        label_status_tr = "Erişilebilir (sürücü kurulu)".to_string();
        if prevented {
            notes.push("Kural eşleşiyor ama cihaz önceden kurulu ve çalışıyor: geriye dönük olmayan kural kurulu cihazı etkilemez.");
        }
    } else {
        states.push(ObservedState::StatusUnknown);
        evidence = if prevented {
            EvidenceLevel::PolicyOnly
        } else {
            EvidenceLevel::None
        };
        label_status_tr = "Durum belirlenemedi".to_string();
    }

    let label_policy_tr = match &windows_rule {
        InstallOutcome::Prevented { rule } => {
            if !states.contains(&ObservedState::WindowsInstallDenied) {
                states.push(ObservedState::WindowsRuleConfigured);
            }
            format!("Engelleme kuralı eşleşiyor ({}: {})", rule.list, rule.entry)
        }
        InstallOutcome::Allowed { rule } => {
            states.push(ObservedState::NoWindowsRestriction);
            format!("İzin kuralı eşleşiyor ({}: {})", rule.list, rule.entry)
        }
        InstallOutcome::NotRestricted => {
            states.push(ObservedState::NoWindowsRestriction);
            "Kural uygulanmamış".to_string()
        }
    };

    if restrictions && rw_deny != prevented && decision.verdict != Verdict::NotApplicable {
        states.push(ObservedState::PolicyMismatch);
        notes.push(if rw_deny {
            "Uyuşmazlık: RustWard bu cihazı reddediyor ama Windows politikası onu engellemiyor."
        } else {
            "Uyuşmazlık: RustWard bu cihaza izin veriyor ama Windows politikası onu engelliyor."
        });
    } else if rw_deny && !prevented {
        notes.push("RustWard kararı yalnızca simülasyondur; Windows bu cihazı engellemiyor.");
    }

    let label_rustward_tr = match decision.verdict {
        Verdict::Deny => "Simülasyonda ret",
        Verdict::Allow => "Simülasyonda izin",
        Verdict::NotApplicable => "Kapsam dışı",
    }
    .to_string();

    let inquiry = decision.classification.inquiry.as_ref();
    ObservedDevice {
        instance_id: record.instance_id.clone(),
        name: device_name(record),
        vid_pid: decision
            .classification
            .usb_ancestor
            .as_ref()
            .map(|a| format!("{:04X}:{:04X}", a.ids.vid, a.ids.pid)),
        reported_vendor: inquiry.map(|i| i.vendor_field.trim_end_matches('_').to_string()),
        reported_product: inquiry
            .and_then(|i| i.product_field.as_ref())
            .map(|p| p.trim_end_matches('_').to_string()),
        hardware_id: record.hardware_ids.first().cloned(),
        rustward_verdict: verdict_code(decision.verdict).into(),
        rustward_reason: reason_code(&decision.reason).into(),
        windows_rule,
        present,
        problem_code: record.problem_code,
        driver_installed: installed,
        states,
        evidence,
        label_rustward_tr,
        label_policy_tr,
        label_status_tr,
        explanation_tr: notes.join(" "),
        history: None,
        assessment: None,
        setupapi_verified,
        setupapi_section_start: setupapi_match.and_then(|m| m.section_start.clone()),
        setupapi_error_detail: setupapi_match.and_then(|m| m.error_detail.clone()),
    }
}

fn find_setupapi_record<'a>(
    denials: &'a [SetupApiDenialRecord],
    instance_id: &str,
) -> Option<&'a SetupApiDenialRecord> {
    denials
        .iter()
        .find(|d| d.instance_id.eq_ignore_ascii_case(instance_id))
}

fn non_zero_container_id(cid: Option<&str>) -> Option<&str> {
    let cid = cid?.trim();
    if cid.is_empty() || cid == "{00000000-0000-0000-0000-000000000000}" {
        None
    } else {
        Some(cid)
    }
}

pub(crate) fn matching_setupapi_denial<'a>(
    record: &DeviceRecord,
    index: &SnapshotIndex<'_>,
    captured: &'a CapturedPolicy,
) -> Option<&'a SetupApiDenialRecord> {
    if captured.setupapi_active_denials.is_empty() {
        return None;
    }
    if let Some(hit) = find_setupapi_record(&captured.setupapi_active_denials, &record.instance_id)
    {
        return Some(hit);
    }
    for anc in index.ancestors(record) {
        if let Some(hit) = find_setupapi_record(&captured.setupapi_active_denials, &anc.instance_id)
        {
            return Some(hit);
        }
    }
    if let Some(cid) = non_zero_container_id(record.container_id.as_deref()) {
        for sib in &index.snapshot().devices {
            if sib
                .container_id
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(cid))
                && let Some(hit) =
                    find_setupapi_record(&captured.setupapi_active_denials, &sib.instance_id)
            {
                return Some(hit);
            }
        }
    }
    if let Some(parent_id) = record
        .parent_instance_id
        .as_deref()
        .filter(|p| p.to_ascii_uppercase().starts_with("USB\\VID_"))
    {
        for sib in &index.snapshot().devices {
            if sib
                .parent_instance_id
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(parent_id))
                && let Some(hit) =
                    find_setupapi_record(&captured.setupapi_active_denials, &sib.instance_id)
            {
                return Some(hit);
            }
        }
    }
    None
}

/// Attach an earlier recorded denial. It is kept only as history when the
/// device is not denied now; the explanation says so.
pub fn attach_history(dev: &mut ObservedDevice, last: Option<HistoricalDenial>) {
    let Some(h) = last else { return };
    if dev.evidence == EvidenceLevel::InstallDenied {
        return;
    }
    let note = "Geçmiş kanıt: Windows bu cihazın kurulumunu daha önce engelledi (kayıtlı); bu engel şu anda gözlenmiyor.";
    dev.explanation_tr = if dev.explanation_tr.is_empty() {
        note.to_string()
    } else {
        format!("{note} {}", dev.explanation_tr)
    };
    dev.history = Some(h);
}

/// Observe every USB storage device of `snapshot`.
#[must_use]
pub fn observe(
    snapshot: &DeviceSnapshot,
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
    captured: &CapturedPolicy,
) -> Observation {
    let decisions = evaluate_snapshot(snapshot, policy, catalog);
    let index = snapshot.index();
    let restrictions = restrictions_configured(&captured.values);
    let devices = decisions
        .iter()
        .filter(|d| is_usb_storage(d))
        .filter_map(|d| {
            index.get(&d.instance_id).map(|r| {
                let setupapi_match = matching_setupapi_denial(r, &index, captured);
                let mut o = observe_device_with_context(
                    r,
                    d,
                    &captured.values,
                    restrictions,
                    captured.setupapi_log_readable,
                    setupapi_match,
                    Some(&index),
                );
                o.assessment = Some(assess(
                    d,
                    catalog,
                    Some(WindowsInput {
                        present: o.present,
                        evidence: o.evidence,
                        driver_installed: o.driver_installed,
                    }),
                ));
                o
            })
        })
        .collect();
    Observation {
        policy_captured_ms: captured.captured_ms,
        policy_key_present: captured.key_present,
        windows_restrictions_configured: restrictions,
        devices,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_install::RESTRICTIONS_KEY;
    use crate::policy_inspect::OsFacts;
    use crate::policy_state::RegData;
    use rustward_core::device::SnapshotSource;
    use rustward_core::policy::{PolicyEnforcementMode, PolicyMode, WorkstationPolicy};

    #[test]
    fn code_1_never_yields_install_denied_and_setupapi_gates_verified_denial() {
        let catalog =
            ValidatedCatalog::from_json(include_str!("../../../config/manufacturer-catalog.json"))
                .unwrap();
        let raw_policy = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-TEST".into(),
            policy_version: 1,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: catalog.catalog().catalog_version.clone(),
            allowed_brands: vec![],
            denied_brands: vec![rustward_core::policy::BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let policy = ValidatedPolicy::validate(raw_policy, &catalog).unwrap();

        let make_snap = |problem_code: Option<u32>| DeviceSnapshot {
            schema_version: 1,
            source: SnapshotSource::Synthetic {
                description: "observer_setupapi_test".into(),
            },
            devices: vec![
                DeviceRecord {
                    instance_id: r"USB\VID_0781&PID_55A3\0101".into(),
                    hardware_ids: vec![r"USB\VID_0781&PID_55A3".into()],
                    enumerator: Some("USB".into()),
                    container_id: Some("{11111111-1111-1111-1111-111111111111}".into()),
                    present: Some(true),
                    ..DeviceRecord::default()
                },
                DeviceRecord {
                    instance_id: r"SCSI\DISK&VEN_USB&PROD_SANDISK_3.2GEN1\7&123&0&000000".into(),
                    hardware_ids: vec![r"SCSI\Disk_____USB_SanDisk_3.2Gen1".into()],
                    class_guid: Some("{4d36e967-e325-11ce-bfc1-08002be10318}".into()),
                    class_name: Some("DiskDrive".into()),
                    enumerator: Some("SCSI".into()),
                    parent_instance_id: Some(r"USB\VID_0781&PID_55A3\0101".into()),
                    container_id: Some("{11111111-1111-1111-1111-111111111111}".into()),
                    present: Some(true),
                    problem_code,
                    ..DeviceRecord::default()
                },
            ],
        };

        let values = PolicySnapshot::default()
            .with(RESTRICTIONS_KEY, "AllowDenyLayered", RegData::Dword(1))
            .with(RESTRICTIONS_KEY, "DenyDeviceIDs", RegData::Dword(1))
            .with(
                &format!(r"{RESTRICTIONS_KEY}\DenyDeviceIDs"),
                "1",
                RegData::Sz(r"SCSI\Disk_____USB_SanDisk_3.2Gen1".into()),
            );

        // Code 1 must NEVER produce EvidenceLevel::InstallDenied.
        let cap_no_setupapi = CapturedPolicy {
            captured_ms: 1,
            key_present: true,
            values: values.clone(),
            read_errors: vec![],
            removable_storage: PolicySnapshot::default(),
            os: OsFacts::default(),
            setupapi_log_readable: true,
            setupapi_active_denials: vec![SetupApiDenialRecord {
                instance_id: r"USB\VID_0781&PID_55A3\0101".into(),
                section_start: Some("2026/11/13 10:00:00.000".into()),
                error_detail: Some("Error 0xe0000248: forbidden".into()),
            }],
        };
        let obs_code1 = observe(&make_snap(Some(1)), &policy, &catalog, &cap_no_setupapi);
        assert_eq!(obs_code1.devices[0].evidence, EvidenceLevel::PolicyOnly);
        assert!(
            !obs_code1.devices[0]
                .states
                .contains(&ObservedState::WindowsInstallDenied)
        );

        // Code 28 WITHOUT matching 0xE0000248 when SetupAPI log is readable => PolicyOnly.
        let cap_readable_empty = CapturedPolicy {
            setupapi_active_denials: vec![],
            ..cap_no_setupapi.clone()
        };
        let obs_unverified = observe(&make_snap(Some(28)), &policy, &catalog, &cap_readable_empty);
        assert_eq!(
            obs_unverified.devices[0].evidence,
            EvidenceLevel::PolicyOnly
        );
        assert!(!obs_unverified.devices[0].setupapi_verified);

        // Code 28 WITH active 0xE0000248 on USB ancestor => InstallDenied + setupapi_verified.
        let obs_verified = observe(&make_snap(Some(28)), &policy, &catalog, &cap_no_setupapi);
        assert_eq!(
            obs_verified.devices[0].evidence,
            EvidenceLevel::InstallDenied
        );
        assert!(obs_verified.devices[0].setupapi_verified);
        assert!(
            obs_verified.devices[0]
                .states
                .contains(&ObservedState::WindowsInstallDenied)
        );

        // Code 28 when SetupAPI log is NOT readable => NEVER InstallDenied.
        let cap_unreadable = CapturedPolicy {
            setupapi_log_readable: false,
            setupapi_active_denials: vec![],
            ..cap_no_setupapi.clone()
        };
        let obs_unreadable = observe(&make_snap(Some(28)), &policy, &catalog, &cap_unreadable);
        assert_eq!(
            obs_unreadable.devices[0].evidence,
            EvidenceLevel::PolicyOnly
        );
        assert!(!obs_unreadable.devices[0].setupapi_verified);
        assert!(
            !obs_unreadable.devices[0]
                .states
                .contains(&ObservedState::WindowsInstallDenied)
        );

        // Code 28 with active disk service or mounted drive letter => NEVER InstallDenied.
        let mut snap_active_service = make_snap(Some(28));
        snap_active_service.devices[1].service = Some("disk".into());
        let obs_active_service = observe(&snap_active_service, &policy, &catalog, &cap_no_setupapi);
        assert_eq!(
            obs_active_service.devices[0].evidence,
            EvidenceLevel::PolicyOnly
        );

        let mut snap_drive_letter = make_snap(Some(28));
        snap_drive_letter.devices[1].drive_letters = vec!["G:".into()];
        snap_drive_letter.devices[1].volume_paths = vec![r"\\?\Volume{1111}\".into()];
        let obs_drive_letter = observe(&snap_drive_letter, &policy, &catalog, &cap_no_setupapi);
        assert_eq!(
            obs_drive_letter.devices[0].evidence,
            EvidenceLevel::PolicyOnly
        );

        // Correlated accessible sibling child (e.g., second LUN under same USB container) => NOT InstallDenied.
        let mut snap_sibling_accessible = make_snap(Some(28));
        snap_sibling_accessible.devices.push(DeviceRecord {
            instance_id: r"SCSI\DISK&VEN_USB&PROD_SANDISK_LUN2\7&123&0&000001".into(),
            class_guid: Some("{4d36e967-e325-11ce-bfc1-08002be10318}".into()),
            class_name: Some("DiskDrive".into()),
            enumerator: Some("SCSI".into()),
            parent_instance_id: Some(r"USB\VID_0781&PID_55A3\0101".into()),
            container_id: Some("{11111111-1111-1111-1111-111111111111}".into()),
            service: Some("disk".into()),
            drive_letters: vec!["G:".into()],
            present: Some(true),
            problem_code: None,
            ..DeviceRecord::default()
        });
        let obs_sibling = observe(
            &snap_sibling_accessible,
            &policy,
            &catalog,
            &cap_no_setupapi,
        );
        assert_eq!(obs_sibling.devices[0].evidence, EvidenceLevel::PolicyOnly);
    }
}
