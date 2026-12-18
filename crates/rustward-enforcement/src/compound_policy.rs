//! Multi-manufacturer compound Windows policy manager.
//!
//! Compiles the administrator's desired manufacturer rules (allowed/denied/disabled)
//! into a unified, conflict-free Windows Group Policy plan (DenyDeviceIDs list and AllowDeviceIDs list),
//! compares it with the observed Windows policy in the registry, computes additions/removals/retentions,
//! enforces strict system-disk and input-device safety guarantees, and manages durable policy revisions.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use rustward_core::catalog::{BrandEntry, IdentifierKind, ValidatedCatalog, Verification};
use rustward_core::classify::{DeviceCategory, classify};
use rustward_core::device::{DeviceRecord, DeviceSnapshot, SnapshotIndex, SnapshotSource};
use rustward_core::evaluate::{TechnicalBrandResolution, resolve_technical_device_brand};
use rustward_core::id_intel::{
    IdentifierCategory, is_enforceable_hardware_id, is_generic_storage_identifier,
};
use rustward_core::ids::{StorageIdNamespace, vendor_level_hardware_id};
use rustward_core::policy::{PolicyEnforcementMode, ValidatedPolicy};

use crate::observer::{correlated_storage_accessible, matching_setupapi_denial};
use crate::policy_eval::evaluate_install;
use crate::policy_inspect::{
    CapturedPolicy, LayeredPolicyCompatibility, evaluate_layered_policy_compatibility,
};
use crate::policy_state::PolicySnapshot;

/// Windows Setup Class GUID for Disk Drives (`{4d36e967-e325-11ce-bfc1-08002be10318}`).
pub const DISK_DRIVE_CLASS_GUID: &str = "{4d36e967-e325-11ce-bfc1-08002be10318}";

fn hash_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Returns true if the identifier is a generic storage class or compatible ID
/// rather than a manufacturer-specific hardware identity.
///
/// Generic IDs like `USBSTOR\GenDisk`, `USBSTOR\Gen Disk`, `Gen Disk`, `GenDisk`,
/// `USBSTOR\Disk`, `SCSI\Disk`, `SCSI\Disk_____USB`, `USBSTOR\RAW`, `USB\Class_08*`
/// are common to all mass storage devices and MUST NEVER be used in manufacturer
/// allow or deny rules, as doing so grants or denies an unintended class-wide scope.
pub fn is_generic_storage_id(id: &str) -> bool {
    is_generic_storage_identifier(id)
}

/// Validates that a hardware identifier is safe and targets only USB storage devices.
///
/// Strictly rejects empty strings, oversized IDs (>260 chars), wildcards, slashes,
/// directory traversal sequences, internal disks (NVMe, VMware virtual disks, SCSI, IDE, PCI),
/// input peripherals (HID keyboards and mice), and cross-manufacturer generic storage identifiers.
pub fn validate_hardware_id(id: &str) -> Result<(), &'static str> {
    let s = id.trim();
    if s.is_empty() {
        return Err("hardware ID cannot be empty");
    }
    if s.len() > 260 {
        return Err("hardware ID exceeds maximum length of 260 characters");
    }
    if s.contains('*') || s.contains('?') || s.contains('/') || s.contains("..") || s.contains('\0')
    {
        return Err("wildcards, slashes, or directory traversal sequences are not allowed");
    }
    let upper = s.to_ascii_uppercase();
    if is_generic_storage_id(s) {
        return Err(
            "generic storage and compatible identifiers cannot be targeted as manufacturer identities",
        );
    }
    if upper.contains("NVME")
        || upper.contains("VMW_")
        || upper.contains("VMWARE")
        || upper.starts_with("PCI\\")
        || upper.starts_with("IDE\\")
        || upper.starts_with("ACPI\\")
    {
        return Err("system disk and internal buses are strictly protected and cannot be targeted");
    }
    if upper.starts_with("HID\\") || upper.contains("KBD") || upper.contains("MOU") {
        return Err(
            "input devices (keyboard, mouse) are strictly protected and cannot be targeted",
        );
    }
    if !upper.starts_with("USBSTOR\\")
        && !upper.starts_with("UASPSTOR\\")
        && !upper.starts_with("USB\\")
        && !upper.starts_with("SCSI\\DISK")
        && !upper.starts_with("SCSI\\_____USB")
    {
        return Err("only USB storage or USB device identifiers are supported");
    }
    if !is_enforceable_hardware_id(s) {
        return Err("identifier is not an enforceable vendor-specific PnP hardware ID");
    }
    Ok(())
}

/// Configured administrator intention for a manufacturer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfiguredIntention {
    /// Allowed brand.
    Allowed,
    /// Explicitly denied brand.
    ExplicitDeny,
    /// Rule disabled (retained for audit, grants no access).
    Disabled,
}

/// How well a manufacturer's technical identity is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCoverage {
    /// Exact hardware IDs verified by lab inspection, vendor docs, or live descriptors.
    Verified,
    /// Partial ID (e.g. only USB VID or generic descriptor known).
    Partial,
    /// Unknown / incomplete (e.g. unverified encrypted storage profile).
    Unknown,
}

/// Live Windows Group Policy status for a manufacturer's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsPolicyStatus {
    /// All required hardware IDs are written and confirmed in Windows Group Policy.
    Applied,
    /// The intended policy is not currently written to Windows Group Policy.
    NotApplied,
    /// Conflict detected with other policy settings or rules.
    Conflict,
    /// Policy cannot be applied due to missing or unsupported technical identifiers.
    Unsupported,
}

/// Independently verified outcome on connected physical devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceOutcomeStatus {
    /// Matching device is connected and accessible in Windows.
    Accessible,
    /// Matching device is connected and Windows device installation was actively denied (PnP Code 28).
    InstallationDenied,
    /// Matching device is allowed by policy, but driver stack needs restart/recovery after prior restriction (PnP Code 28).
    DriverRecoveryNeeded,
    /// No matching device currently connected to the workstation.
    NotConnected,
    /// Device state cannot be determined with available evidence.
    Unknown,
}

/// Localized message string pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizedText {
    /// Turkish rendering.
    pub tr: String,
    /// English rendering.
    pub en: String,
}

impl LocalizedText {
    /// Construct a new bilingual text pair.
    pub fn new(tr: impl Into<String>, en: impl Into<String>) -> Self {
        Self {
            tr: tr.into(),
            en: en.into(),
        }
    }
}

/// Single authoritative lifecycle state for policy synchronization and OS enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritativePolicyStatus {
    /// No active RustWard or Windows Device Installation restriction policy configured.
    #[default]
    NotConfigured,
    /// Policy rules are configured in RustWard, awaiting synchronization to Windows GPO.
    PendingChanges,
    /// Policy write transaction is currently in progress.
    Applying,
    /// Compiled policy rules match Windows registry readback cleanly.
    AppliedToWindows,
    /// Registry rules match AND live OS enforcement / SetupAPI verification succeeded with zero drift.
    VerifiedInWindows,
    /// Partial rules, allow/deny overlap, stale GPO entries, or registry drift detected.
    PartialDrift,
    /// Policy compilation or OS write operation failed.
    Error,
    /// Registry write/readback failed and Windows state triggered or requires rollback.
    RollbackRequired,
}

/// Explicit 5-stage verification breakdown for Windows Device Install enforcement.
/// Separates policy planning, registry/GPO writing, readback verification, actual device
/// enforcement verification, and partial/unverified states so UI never conflates
/// GPO write/readback with verified device blocking.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerificationStagesView {
    /// Stage 1: Policy specification has been compiled/planned cleanly.
    pub policy_planned: bool,
    /// Stage 2: Expected policy rules are written to Windows DeviceInstall Restrictions.
    pub policy_written: bool,
    /// Stage 3: Written policy lists and retroactive/layering flags read back without drift.
    pub policy_readback_ok: bool,
    /// Stage 4: Live/observed Windows evidence confirms real device denial(s) with no unblocked targets.
    pub device_enforcement_verified: bool,
    /// Stage 5: Enforcement is only partially verified or remains unverified
    /// (e.g. policy write/readback only with 0 denied targets, or non-allowed USB storage stays accessible).
    pub enforcement_partial_or_unverified: bool,
    /// Stage 6 / Anomaly: External or pre-existing Code 28 denial observed while RustWard policy is NOT active.
    #[serde(default)]
    pub external_denial_observed: bool,
    /// Machine-readable stage code: `not_configured` | `policy_planned` | `policy_written` |
    /// `policy_readback_ok` | `device_enforcement_verified` | `enforcement_partial` |
    /// `enforcement_unverified` | `external_denial_observed`.
    pub stage_code: String,
    /// Number of connected USB storage devices currently verified denied by Windows (e.g. Code 28).
    pub verified_denied_devices: u32,
    /// Number of connected USB storage devices required to be blocked that stay accessible or unverified.
    pub unverified_or_accessible_denied_devices: u32,
    /// Turkish one-line summary of the current verification stage.
    pub summary_tr: String,
    /// English one-line summary of the current verification stage.
    pub summary_en: String,
}

/// Diagnostic view of a catalog candidate identifier string (preserved verbatim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateIdentifierView {
    /// Exact verbatim candidate string (internal whitespace and underscores intact).
    pub value: String,
    /// Semantic PnP category.
    pub category: IdentifierCategory,
    /// Verification status.
    pub verification: Verification,
    /// Provenance string.
    pub source: String,
    /// True when the candidate is a generic ID or unusable token (`Gen Disk`, `USBSTOR\Gen Disk`, `gisa`, `pola`).
    pub generic_or_unusable: bool,
    /// True only when explicitly lab-verified and promoted into enforceable `hardware_ids`.
    pub promoted: bool,
    /// Live connected PnP instance ID that matched this candidate string, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_matched_instance_id: Option<String>,
    /// Diagnostic rationale explaining gating or usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Detailed policy status view for one manufacturer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManufacturerPolicyView {
    /// Catalog brand identifier slug.
    pub brand_id: String,
    /// Display name (e.g. "Kingston", "SanDisk", "TÜBİTAK SIR Secure Flash", "ASELSAN").
    pub display_name: String,
    /// Search aliases preserved verbatim.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Configured intention in RustWard policy.
    pub configured_intention: ConfiguredIntention,
    /// Identity coverage status.
    pub identity_coverage: IdentityCoverage,
    /// Matching technical hardware IDs/prefixes used for Windows policy.
    pub hardware_ids: Vec<String>,
    /// Candidate/unverified strings carried for visibility and lab verification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_identifiers: Vec<CandidateIdentifierView>,
    /// Exact hardware IDs currently observed on connected matching physical USB storage devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_hardware_ids: Vec<String>,
    /// Number of currently connected USB storage nodes matching this manufacturer.
    #[serde(default)]
    pub connected_count: usize,
    /// Effective Windows Group Policy status.
    pub windows_policy: WindowsPolicyStatus,
    /// Live physical device outcome.
    pub device_outcome: DeviceOutcomeStatus,
    /// Informational administrator notes or coverage limitations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Authoritative compiled Windows policy representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledWindowsPolicy {
    /// Durable revision ID (first 16 hex chars of SHA-256 fingerprint).
    pub revision_id: String,
    /// Configured enforcement model (`DefaultDeny` allowlist vs `DefaultAllow` denylist).
    #[serde(default)]
    pub enforcement_mode: PolicyEnforcementMode,
    /// Layer 1 allowlist: internal/system disk instance IDs exempted from Layer 3 class blocks.
    #[serde(default)]
    pub allow_instance_ids: Vec<String>,
    /// Layer 1 denylist: specific non-allowed/unknown USB storage instance IDs blocked directly.
    #[serde(default)]
    pub deny_instance_ids: Vec<String>,
    /// Whether `DenyInstanceIDsRetroactive` must be set to 1.
    #[serde(default)]
    pub deny_instance_ids_retroactive: bool,
    /// Layer 2 sorted, unique hardware IDs to be written to `DenyDeviceIDs`.
    pub deny_hardware_ids: Vec<String>,
    /// Layer 2 sorted, unique hardware IDs to be written to `AllowDeviceIDs`.
    pub allow_hardware_ids: Vec<String>,
    /// Layer 3 setup class GUIDs written to `DenyDeviceClasses` (DiskDrive class under `DefaultDeny`).
    #[serde(default)]
    pub deny_device_classes: Vec<String>,
    /// ALWAYS false so `DenyDeviceClassesRetroactive = 0` preserves existing internal disks.
    #[serde(default)]
    pub deny_device_classes_retroactive: bool,
    /// Whether `DenyDeviceIDsRetroactive` must be set to 1.
    pub retroactive: bool,
    /// Whether `AllowDenyLayered = 1` must be set in Windows policy.
    #[serde(default)]
    pub layered: bool,
    /// Strictly false (`DenyUnspecified` is NEVER enabled by RustWard).
    #[serde(default)]
    pub deny_unspecified: bool,
    /// Full SHA-256 hex fingerprint of this compiled policy state.
    pub fingerprint: String,
}

/// Authoritative observed Windows policy captured from the live workstation registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedWindowsPolicy {
    /// Active denied hardware IDs found under `DenyDeviceIDs`.
    pub active_denies: Vec<String>,
    /// Active allowed hardware IDs found under `AllowDeviceIDs`.
    pub active_allows: Vec<String>,
    /// Active allowed instance IDs under `AllowInstanceIDs`.
    #[serde(default)]
    pub active_allow_instances: Vec<String>,
    /// Active denied instance IDs under `DenyInstanceIDs`.
    #[serde(default)]
    pub active_deny_instances: Vec<String>,
    /// Active denied setup class GUIDs under `DenyDeviceClasses`.
    #[serde(default)]
    pub active_deny_classes: Vec<String>,
    /// Whether `DenyDeviceClassesRetroactive` is set to 1 in registry.
    #[serde(default)]
    pub deny_device_classes_retroactive: bool,
    /// Whether `DenyInstanceIDsRetroactive` is set to 1 in registry.
    #[serde(default)]
    pub deny_instance_ids_retroactive: bool,
    /// Whether `AllowDenyLayered` is set to 1 in registry.
    #[serde(default)]
    pub layered: bool,
    /// Whether dangerous `DenyUnspecified = 1` flag was detected in registry.
    #[serde(default)]
    pub deny_unspecified: bool,
    /// Whether `DenyDeviceIDsRetroactive` is set to 1 in the live registry.
    pub retroactive: bool,
    /// Whether any Device Installation Restrictions GPO setting is currently active.
    pub raw_gpo_present: bool,
    /// Full SHA-256 hex fingerprint of the live observed policy.
    pub fingerprint: String,
}

/// Differences between desired compiled policy and observed live Windows policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundPolicyDiff {
    /// Hardware IDs that will be added to `DenyDeviceIDs`.
    pub added_denies: Vec<String>,
    /// Hardware IDs that will be removed from `DenyDeviceIDs`.
    pub removed_denies: Vec<String>,
    /// Managed hardware IDs already present in `DenyDeviceIDs`.
    pub retained_denies: Vec<String>,
    /// Hardware IDs that will be added to `AllowDeviceIDs`.
    #[serde(default)]
    pub added_allows: Vec<String>,
    /// Hardware IDs that will be removed from `AllowDeviceIDs`.
    #[serde(default)]
    pub removed_allows: Vec<String>,
    /// Instance IDs that will be added to `AllowInstanceIDs`.
    #[serde(default)]
    pub added_allow_instances: Vec<String>,
    /// Instance IDs that will be removed from `AllowInstanceIDs`.
    #[serde(default)]
    pub removed_allow_instances: Vec<String>,
    /// Instance IDs that will be added to `DenyInstanceIDs`.
    #[serde(default)]
    pub added_deny_instances: Vec<String>,
    /// Instance IDs that will be removed from `DenyInstanceIDs`.
    #[serde(default)]
    pub removed_deny_instances: Vec<String>,
    /// Setup classes that will be added to `DenyDeviceClasses`.
    #[serde(default)]
    pub added_deny_classes: Vec<String>,
    /// Setup classes that will be removed from `DenyDeviceClasses`.
    #[serde(default)]
    pub removed_deny_classes: Vec<String>,
    /// Whether `AllowDenyLayered`, `DenyUnspecified`, or retroactive flags differ.
    #[serde(default)]
    pub flag_drift: bool,
    /// Whether the live Windows policy is already fully synchronized with the desired compiled policy.
    pub is_synchronized: bool,
}

/// Status view of an explicit device override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOverrideView {
    /// Target hardware ID.
    pub hardware_id: String,
    /// Device instance ID if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    /// Human-readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// True if deny override, false if allow override.
    pub denied: bool,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Windows Group Policy status.
    pub windows_status: WindowsPolicyStatus,
    /// Verified physical device outcome.
    pub device_outcome: DeviceOutcomeStatus,
}

fn default_true() -> bool {
    true
}

/// Unified compound policy plan presented to the administrator and UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundPolicyPlanView {
    /// Durable revision ID of the plan.
    pub revision_id: String,
    /// Version of the underlying RustWard policy.
    pub policy_version: u64,
    /// Effective enforcement mode (`default_deny` allowlist vs `default_allow` denylist).
    #[serde(default)]
    pub enforcement_mode: PolicyEnforcementMode,
    /// Single authoritative synchronization and verification state.
    #[serde(default)]
    pub status: AuthoritativePolicyStatus,
    /// Manufacturer policy breakdown.
    pub manufacturers: Vec<ManufacturerPolicyView>,
    /// Active device-level overrides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_overrides: Vec<DeviceOverrideView>,
    /// Compiled Windows policy.
    pub compiled: CompiledWindowsPolicy,
    /// Observed live Windows policy.
    pub observed: ObservedWindowsPolicy,
    /// Calculated diff between compiled and observed policy.
    pub diff: CompoundPolicyDiff,
    /// Verified safety assurances (internal NVMe disk and HID peripherals protection).
    pub safety_checklist: Vec<String>,
    /// Whether this compound policy can be applied to Windows.
    pub can_apply: bool,
    /// Reason if application is blocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_reason: Option<LocalizedText>,
    /// Whether the detected Windows OS edition + build/UBR supports layered Device Installation Restrictions.
    #[serde(default = "default_true")]
    pub os_supported: bool,
    /// Explanation when Windows edition/build/UBR is unsupported or cannot be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_support_reason: Option<String>,
    /// Whether the compound policy is currently synchronized in Windows (applied or verified).
    pub is_applied: bool,
    /// Explicit verification breakdown distinguishing plan, write, readback, device proof, partial, and external denial states.
    #[serde(default)]
    pub verification: VerificationStagesView,
}

fn collect_list_if_enabled(
    snapshot: &PolicySnapshot,
    list_name: &str,
    uppercase: bool,
) -> (bool, BTreeSet<String>) {
    let mut set = BTreeSet::new();
    let enabled = snapshot.dword(list_name) == Some(1);
    let sub =
        format!(r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions\{list_name}");
    let entries = snapshot.list(list_name);
    let has_sub_entries = !entries.is_empty();
    let _ = sub;
    if enabled {
        for val in entries.into_values() {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                set.insert(if uppercase {
                    trimmed.to_ascii_uppercase()
                } else {
                    trimmed.to_ascii_lowercase()
                });
            }
        }
    }
    (enabled || has_sub_entries, set)
}

/// Extracts observed Windows Device Installation Restrictions from a live captured registry snapshot.
#[must_use]
pub fn extract_observed_policy(snapshot: &PolicySnapshot) -> ObservedWindowsPolicy {
    let (p_deny_ids, active_denies) = collect_list_if_enabled(snapshot, "DenyDeviceIDs", true);
    let (p_allow_ids, active_allows) = collect_list_if_enabled(snapshot, "AllowDeviceIDs", true);
    let (p_allow_inst, active_allow_instances) =
        collect_list_if_enabled(snapshot, "AllowInstanceIDs", true);
    let (p_deny_inst, active_deny_instances) =
        collect_list_if_enabled(snapshot, "DenyInstanceIDs", true);
    let (p_deny_cls, active_deny_classes) =
        collect_list_if_enabled(snapshot, "DenyDeviceClasses", false);

    let retroactive = snapshot.dword("DenyDeviceIDsRetroactive") == Some(1);
    let deny_instance_ids_retroactive = snapshot.dword("DenyInstanceIDsRetroactive") == Some(1);
    let deny_device_classes_retroactive = snapshot.dword("DenyDeviceClassesRetroactive") == Some(1);
    let layered = snapshot.dword("AllowDenyLayered") == Some(1);
    let deny_unspecified = snapshot.dword("DenyUnspecified") == Some(1);

    let raw_gpo_present = p_deny_ids
        || p_allow_ids
        || p_allow_inst
        || p_deny_inst
        || p_deny_cls
        || deny_unspecified
        || snapshot.dword("AllowDeviceClasses") == Some(1)
        || snapshot.dword("DenyRemovableDevices") == Some(1);

    let denies_vec: Vec<String> = active_denies.into_iter().collect();
    let allows_vec: Vec<String> = active_allows.into_iter().collect();
    let allow_inst_vec: Vec<String> = active_allow_instances.into_iter().collect();
    let deny_inst_vec: Vec<String> = active_deny_instances.into_iter().collect();
    let deny_cls_vec: Vec<String> = active_deny_classes.into_iter().collect();

    let mut hasher = Sha256::new();
    for (tag, list) in [
        ("deny:", &denies_vec),
        ("allow:", &allows_vec),
        ("allow_inst:", &allow_inst_vec),
        ("deny_inst:", &deny_inst_vec),
        ("deny_cls:", &deny_cls_vec),
    ] {
        for item in list {
            hasher.update(tag.as_bytes());
            hasher.update(item.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.update(if layered {
        b"layered:1\n"
    } else {
        b"layered:0\n"
    });
    hasher.update(if deny_unspecified {
        b"deny_unspec:1\n"
    } else {
        b"deny_unspec:0\n"
    });
    hasher.update(if deny_device_classes_retroactive {
        b"cls_retro:1\n"
    } else {
        b"cls_retro:0\n"
    });
    hasher.update(if deny_instance_ids_retroactive {
        b"inst_retro:1\n"
    } else {
        b"inst_retro:0\n"
    });
    hasher.update(if retroactive {
        b"retro:1\n"
    } else {
        b"retro:0\n"
    });
    let fingerprint = hash_to_hex(&hasher.finalize());

    ObservedWindowsPolicy {
        active_denies: denies_vec,
        active_allows: allows_vec,
        active_allow_instances: allow_inst_vec,
        active_deny_instances: deny_inst_vec,
        active_deny_classes: deny_cls_vec,
        deny_device_classes_retroactive,
        deny_instance_ids_retroactive,
        layered,
        deny_unspecified,
        retroactive,
        raw_gpo_present,
        fingerprint,
    }
}

fn is_internal_bus_disk(dev: &DeviceRecord, index: &SnapshotIndex<'_>) -> bool {
    if dev.is_system_disk == Some(true) {
        return true;
    }
    if let Some(bus) = dev.bus_type.as_deref() {
        let b = bus.trim().to_ascii_uppercase();
        if matches!(
            b.as_str(),
            "NVME" | "SATA" | "SAS" | "ATA" | "ATAPI" | "RAID" | "PCI" | "SPACES"
        ) {
            return true;
        }
    }
    let enum_name = dev.enumerator_name();
    let inst_upper = dev.instance_id.to_ascii_uppercase();
    if matches!(enum_name.as_str(), "NVME" | "IDE" | "ACPI" | "PCI")
        || inst_upper.contains("NVME")
        || inst_upper.contains("VMW_")
        || inst_upper.contains("VMWARE")
        || dev.hardware_ids.iter().any(|h| {
            let u = h.to_ascii_uppercase();
            u.contains("NVME") || u.contains("VMW_") || u.contains("VMWARE")
        })
    {
        return true;
    }
    if enum_name == "SCSI" && !dev.is_usb_storage_driver() {
        let has_usb_ancestor = index.ancestors(dev).iter().any(|a| {
            let a_enum = a.enumerator_name();
            a_enum == "USB"
                || a_enum == "USBSTOR"
                || a.instance_id.to_ascii_uppercase().starts_with("USB\\")
        }) || dev
            .parent_instance_id
            .as_deref()
            .is_some_and(|p| p.to_ascii_uppercase().starts_with("USB\\"));
        if !has_usb_ancestor {
            return true;
        }
    }
    false
}

fn is_manageable_usb_storage_node(dev: &DeviceRecord, index: &SnapshotIndex<'_>) -> bool {
    if is_internal_bus_disk(dev, index) {
        return false;
    }
    match classify(index, dev).category {
        DeviceCategory::UsbStorageDisk { .. } | DeviceCategory::UsbStorageOtherType { .. } => true,
        DeviceCategory::SystemOrNonUsbStorage
        | DeviceCategory::UsbStorageInterface
        | DeviceCategory::UsbPortableDevice
        | DeviceCategory::Peripheral { .. } => false,
        DeviceCategory::StorageAttachmentUnknown | DeviceCategory::Other => {
            dev.is_usb_storage_driver()
                || (dev.class_is(DISK_DRIVE_CLASS_GUID)
                    && (dev.enumerator_name() == "USBSTOR"
                        || (dev.enumerator_name() == "SCSI"
                            && dev
                                .parent_instance_id
                                .as_deref()
                                .is_some_and(|p| p.to_ascii_uppercase().starts_with("USB\\")))))
        }
    }
}

fn is_internal_disk_instance(dev: &DeviceRecord, index: &SnapshotIndex<'_>) -> bool {
    !is_manageable_usb_storage_node(dev, index)
        && is_internal_bus_disk(dev, index)
        && !dev.enumerator_name().starts_with("USB")
        && (dev.class_is(DISK_DRIVE_CLASS_GUID)
            || dev.is_system_disk == Some(true)
            || matches!(dev.enumerator_name().as_str(), "NVME" | "IDE" | "SCSI"))
}

fn validate_instance_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 260 {
        return false;
    }
    if trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.chars().any(char::is_control)
        || !trimmed.contains('\\')
        || is_generic_storage_id(trimmed)
    {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    !upper.starts_with("HTREE\\")
        && !upper.starts_with("ROOT\\")
        && !upper.starts_with("ACPI\\")
        && !upper.starts_with("PCI\\")
        && !upper.starts_with("NVME\\")
        && !upper.starts_with("HID\\")
        && !upper.starts_with("BTH\\")
        && !upper.starts_with("SWD\\")
        && !upper.starts_with("HDAUDIO\\")
        && !upper.starts_with("STORAGE\\")
}

fn is_usb_disk_brand_candidate(dev: &DeviceRecord, index: &SnapshotIndex<'_>) -> bool {
    is_manageable_usb_storage_node(dev, index)
        && !matches!(
            classify(index, dev).category,
            DeviceCategory::UsbStorageOtherType { .. }
        )
}

fn dev_has_brand_conflict(
    dev: &DeviceRecord,
    index: &SnapshotIndex<'_>,
    policy: Option<&ValidatedPolicy>,
    catalog: &ValidatedCatalog,
) -> bool {
    let cls = classify(index, dev);
    matches!(
        resolve_technical_device_brand(dev, &cls, policy, catalog),
        TechnicalBrandResolution::Matched {
            conflicting_vid_brands: Some(_),
            ..
        }
    )
}

/// Evaluates whether a manageable USB storage devnode must be blocked under layered GPO semantics
/// (`InstanceID` overrides `DeviceID`/`Brand`, which overrides mode; Deny beats Allow within same layer).
fn is_device_must_deny(
    dev: &DeviceRecord,
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
    index: &SnapshotIndex<'_>,
    manufacturer_views: &[ManufacturerPolicyView],
    enforcement_mode: PolicyEnforcementMode,
) -> bool {
    let inner_policy = policy.policy();
    let inner_catalog = catalog.catalog();

    let denied_by_inst = inner_policy.denied_devices.iter().any(|d| {
        d.enabled
            && d.instance_id
                .as_deref()
                .is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
    });
    if denied_by_inst {
        return true;
    }

    let allowed_by_inst = inner_policy.allowed_devices.iter().any(|a| {
        a.enabled
            && a.instance_id
                .as_deref()
                .is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
    });
    if allowed_by_inst {
        return false;
    }

    if dev_has_brand_conflict(dev, index, Some(policy), catalog) {
        return true;
    }

    let denied_by_hwid = inner_policy
        .denied_devices
        .iter()
        .any(|d| d.enabled && d.instance_id.is_none() && dev.has_id(&d.hardware_id));
    let denied_by_brand = manufacturer_views.iter().any(|m| {
        m.configured_intention == ConfiguredIntention::ExplicitDeny
            && inner_catalog
                .brands
                .iter()
                .find(|b| b.id == m.brand_id)
                .is_some_and(|b| {
                    dev_matches_brand_strict(dev, b, &m.hardware_ids, index, Some(policy), catalog)
                })
    });
    if denied_by_hwid || denied_by_brand {
        return true;
    }

    let allowed_by_hwid = inner_policy
        .allowed_devices
        .iter()
        .any(|a| a.enabled && a.instance_id.is_none() && dev.has_id(&a.hardware_id));
    let allowed_by_brand = manufacturer_views.iter().any(|m| {
        m.configured_intention == ConfiguredIntention::Allowed
            && (enforcement_mode == PolicyEnforcementMode::DefaultAllow
                || !m.hardware_ids.is_empty())
            && inner_catalog
                .brands
                .iter()
                .find(|b| b.id == m.brand_id)
                .is_some_and(|b| {
                    dev_matches_brand_strict(dev, b, &m.hardware_ids, index, Some(policy), catalog)
                })
    });
    if allowed_by_hwid || allowed_by_brand {
        return false;
    }

    enforcement_mode == PolicyEnforcementMode::DefaultDeny
}

fn dev_matches_brand_strict(
    dev: &DeviceRecord,
    brand: &BrandEntry,
    resolved_ids: &[String],
    index: &SnapshotIndex<'_>,
    policy: Option<&ValidatedPolicy>,
    catalog: &ValidatedCatalog,
) -> bool {
    if !is_usb_disk_brand_candidate(dev, index) {
        return false;
    }
    let cls = classify(index, dev);
    match resolve_technical_device_brand(dev, &cls, policy, catalog) {
        TechnicalBrandResolution::Matched {
            brand_id,
            conflicting_vid_brands,
            ..
        } => conflicting_vid_brands.is_none() && brand_id == brand.id,
        TechnicalBrandResolution::GenericVendor { .. }
        | TechnicalBrandResolution::UnknownVendor { .. } => false,
        TechnicalBrandResolution::MissingIdentity => {
            resolved_ids.iter().any(|id| dev.has_id(id))
                || brand
                    .identifiers
                    .iter()
                    .any(|i| i.kind == IdentifierKind::HardwareId && dev.has_id(&i.value))
        }
    }
}

struct BrandResolution {
    ids: Vec<String>,
    coverage: IdentityCoverage,
    notes: Option<String>,
    candidate_views: Vec<CandidateIdentifierView>,
    live_hardware_ids: Vec<String>,
    connected_count: usize,
}

/// Identifies matching technical hardware IDs for a catalog brand without ever mutating
/// candidate strings or promoting generic/unverified IDs into active rules.
fn resolve_brand_hardware_ids(
    brand: &BrandEntry,
    inventory: &[DeviceRecord],
    index: &SnapshotIndex<'_>,
    catalog: &ValidatedCatalog,
) -> BrandResolution {
    let mut ids = BTreeSet::new();
    let mut has_lab_verified = false;
    let mut has_partial = false;
    let mut notes = brand.notes.clone();

    // 1. Technical identifiers declared directly in catalog
    for ident in &brand.identifiers {
        match ident.kind {
            IdentifierKind::InquiryVendor => {
                if ident.verification == Verification::LabVerified {
                    has_lab_verified = true;
                } else {
                    has_partial = true;
                }
                if let Some(vendor_id) =
                    vendor_level_hardware_id(StorageIdNamespace::Usbstor, "Disk", &ident.value)
                        .ok()
                        .filter(|v| validate_hardware_id(v).is_ok())
                {
                    ids.insert(vendor_id.to_ascii_uppercase());
                }
                if let Some(scsi_id) =
                    vendor_level_hardware_id(StorageIdNamespace::Scsi, "Disk", &ident.value)
                        .ok()
                        .filter(|v| validate_hardware_id(v).is_ok())
                {
                    ids.insert(scsi_id.to_ascii_uppercase());
                }
            }
            IdentifierKind::HardwareId => {
                let raw = ident.value.trim();
                if validate_hardware_id(raw).is_ok() && !is_generic_storage_id(raw) {
                    if ident.verification == Verification::LabVerified {
                        has_lab_verified = true;
                    } else {
                        has_partial = true;
                    }
                    ids.insert(raw.to_ascii_uppercase());
                }
            }
            IdentifierKind::UsbVid => {
                has_partial = true;
            }
        }
    }

    // 2. Candidate identifiers (never promoted unless LabVerified + specific + non-generic)
    let mut candidate_views = Vec::with_capacity(brand.candidate_identifiers.len());
    for cand in &brand.candidate_identifiers {
        let can_promote = cand.verification == Verification::LabVerified
            && !cand.generic_or_unusable
            && !is_generic_storage_id(&cand.value)
            && validate_hardware_id(&cand.value).is_ok();
        if can_promote {
            ids.insert(cand.value.trim().to_ascii_uppercase());
            has_lab_verified = true;
        }

        let live_match = inventory.iter().find(|dev| {
            dev.present == Some(true)
                && is_manageable_usb_storage_node(dev, index)
                && (dev
                    .hardware_ids
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&cand.value))
                    || dev
                        .compatible_ids
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&cand.value))
                    || dev.instance_id.eq_ignore_ascii_case(&cand.value)
                    || dev
                        .friendly_name
                        .as_deref()
                        .is_some_and(|f| f.eq_ignore_ascii_case(&cand.value)))
        });

        candidate_views.push(CandidateIdentifierView {
            value: cand.value.clone(),
            category: cand.category,
            verification: cand.verification,
            source: cand.source.clone(),
            generic_or_unusable: cand.generic_or_unusable,
            promoted: can_promote,
            live_matched_instance_id: live_match.map(|d| d.instance_id.clone()),
            note: cand.note.clone(),
        });
    }

    // 3. Correlate connected USB disk nodes (internal disks, peripherals, virtual CD-ROM LUNs,
    //    friendly-name spoofs, and VID/INQUIRY conflicts are strictly excluded).
    let mut live_hwids = BTreeSet::new();
    let mut connected_count = 0usize;
    let initial_ids: Vec<String> = ids.iter().cloned().collect();
    let catalog_has_brand_anchor = !brand.identifiers.is_empty() || !initial_ids.is_empty();

    for dev in inventory {
        if !dev_matches_brand_strict(dev, brand, &initial_ids, index, None, catalog) {
            continue;
        }
        if dev.present == Some(true) {
            connected_count += 1;
        }
        for hwid in &dev.hardware_ids {
            let trimmed = hwid.trim();
            if !trimmed.is_empty() {
                live_hwids.insert(trimmed.to_ascii_uppercase());
            }
            if catalog_has_brand_anchor {
                let upper = trimmed.to_ascii_uppercase();
                if validate_hardware_id(&upper).is_ok() && !is_generic_storage_id(&upper) {
                    ids.insert(upper);
                    has_partial = true;
                }
            }
        }
    }

    let coverage = if ids.is_empty() {
        if brand.identifiers.is_empty() && notes.is_none() {
            notes = Some(
                "Kimlik tanımlayıcıları henüz doğrulanmadı; laboratuvar incelemesi bekleniyor. Windows kuralı oluşturulamaz."
                    .into(),
            );
        }
        IdentityCoverage::Unknown
    } else if has_lab_verified {
        IdentityCoverage::Verified
    } else if has_partial {
        IdentityCoverage::Partial
    } else {
        IdentityCoverage::Unknown
    };

    BrandResolution {
        ids: ids.into_iter().collect(),
        coverage,
        notes,
        candidate_views,
        live_hardware_ids: live_hwids.into_iter().collect(),
        connected_count,
    }
}

fn diff_sorted(desired: &[String], active: &[String]) -> (Vec<String>, Vec<String>) {
    let added = desired
        .iter()
        .filter(|id| !active.contains(id))
        .cloned()
        .collect();
    let removed = active
        .iter()
        .filter(|id| !desired.contains(id))
        .cloned()
        .collect();
    (added, removed)
}

fn device_matches_observed_gpo_deny(dev: &DeviceRecord, observed: &ObservedWindowsPolicy) -> bool {
    if !observed.raw_gpo_present {
        return false;
    }
    let inst_upper = dev.instance_id.trim().to_ascii_uppercase();
    if observed.active_allow_instances.contains(&inst_upper) {
        return false;
    }
    if observed.active_deny_instances.contains(&inst_upper) {
        return true;
    }
    if dev
        .hardware_ids
        .iter()
        .chain(dev.compatible_ids.iter())
        .any(|h| {
            observed
                .active_denies
                .contains(&h.trim().to_ascii_uppercase())
        })
    {
        return true;
    }
    observed.layered && observed.active_deny_classes.iter().any(|c| dev.class_is(c))
}

fn is_device_install_denied_verified(
    dev: &DeviceRecord,
    index: &SnapshotIndex<'_>,
    captured: Option<&CapturedPolicy>,
    observed: &ObservedWindowsPolicy,
) -> bool {
    if dev.present != Some(true) || dev.problem_code != Some(28) {
        return false;
    }
    if !device_matches_observed_gpo_deny(dev, observed) {
        return false;
    }
    if correlated_storage_accessible(dev, Some(index)) {
        return false;
    }
    let Some(cap) = captured else {
        return false;
    };
    cap.setupapi_log_readable && matching_setupapi_denial(dev, index, cap).is_some()
}

fn outcome_severity(status: DeviceOutcomeStatus, expected_allowed: bool) -> u8 {
    if expected_allowed {
        // For allowed rules, any blocked/recovery-needed unit overrides Accessible.
        match status {
            DeviceOutcomeStatus::NotConnected => 0,
            DeviceOutcomeStatus::Accessible => 1,
            DeviceOutcomeStatus::Unknown => 2,
            DeviceOutcomeStatus::DriverRecoveryNeeded => 3,
            DeviceOutcomeStatus::InstallationDenied => 4,
        }
    } else {
        // For denied rules, any Accessible or Unknown unit prevents claiming InstallationDenied.
        match status {
            DeviceOutcomeStatus::NotConnected => 0,
            DeviceOutcomeStatus::InstallationDenied => 1,
            DeviceOutcomeStatus::DriverRecoveryNeeded => 2,
            DeviceOutcomeStatus::Unknown => 3,
            DeviceOutcomeStatus::Accessible => 4,
        }
    }
}

fn aggregate_device_outcome(
    current: DeviceOutcomeStatus,
    next: DeviceOutcomeStatus,
    expected_allowed: bool,
) -> DeviceOutcomeStatus {
    if outcome_severity(next, expected_allowed) > outcome_severity(current, expected_allowed) {
        next
    } else {
        current
    }
}

/// Compiles all active manufacturer rules and enforcement mode into a unified,
/// conflict-free multi-layer Windows Group Policy plan.
#[must_use]
pub fn compile_compound_policy(
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
    inventory: &[DeviceRecord],
    snapshot: Option<&PolicySnapshot>,
    retroactive: bool,
) -> CompoundPolicyPlanView {
    let synthetic_capture = snapshot.map(|s| CapturedPolicy {
        captured_ms: 0,
        key_present: !s.values.is_empty(),
        values: s.clone(),
        ..CapturedPolicy::default()
    });
    compile_compound_policy_with_capture(
        policy,
        catalog,
        inventory,
        synthetic_capture.as_ref(),
        retroactive,
        true,
    )
}

/// Compiles the compound Windows policy plan with full read-only capture metadata
/// (`SetupAPI` log readability, `0xE0000248` active denials, `OS` edition/build facts,
/// and whether non-present devices were enumerated).
#[must_use]
pub fn compile_compound_policy_with_capture(
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
    inventory: &[DeviceRecord],
    captured: Option<&CapturedPolicy>,
    retroactive: bool,
    includes_non_present: bool,
) -> CompoundPolicyPlanView {
    let empty_snap = PolicySnapshot::default();
    let snap = captured.map_or(&empty_snap, |c| &c.values);
    let os_compat = captured.map_or(
        LayeredPolicyCompatibility {
            supported: true,
            reason: None,
        },
        |c| evaluate_layered_policy_compatibility(&c.os),
    );
    let observed = extract_observed_policy(snap);

    let snap_wrapper = DeviceSnapshot {
        schema_version: rustward_core::device::SNAPSHOT_SCHEMA_VERSION,
        source: SnapshotSource::Synthetic {
            description: "compound_policy_compiler_index".into(),
        },
        devices: inventory.to_vec(),
    };
    let index = snap_wrapper.index();

    let inner_policy = policy.policy();
    let inner_catalog = catalog.catalog();
    let enforcement_mode = inner_policy.enforcement_mode;

    let mut manufacturer_views = Vec::new();
    let mut planned_denies = BTreeSet::new();
    let mut planned_allows = BTreeSet::new();
    let mut allow_instance_ids = BTreeSet::new();
    let mut deny_instance_ids = BTreeSet::new();

    for brand in &inner_catalog.brands {
        let resolved = resolve_brand_hardware_ids(brand, inventory, &index, catalog);
        let ids = resolved.ids;
        let coverage = resolved.coverage;
        let notes = resolved.notes;

        let configured_intention = if let Some(rule) = inner_policy
            .denied_brands
            .iter()
            .find(|r| r.brand_id == brand.id)
        {
            if rule.enabled {
                ConfiguredIntention::ExplicitDeny
            } else {
                ConfiguredIntention::Disabled
            }
        } else if let Some(rule) = inner_policy
            .allowed_brands
            .iter()
            .find(|r| r.brand_id == brand.id)
        {
            if rule.enabled {
                ConfiguredIntention::Allowed
            } else {
                ConfiguredIntention::Disabled
            }
        } else {
            ConfiguredIntention::Disabled
        };

        if configured_intention == ConfiguredIntention::ExplicitDeny {
            for id in &ids {
                if validate_hardware_id(id).is_ok() && !is_generic_storage_id(id) {
                    planned_denies.insert(id.clone());
                }
            }
        } else if configured_intention == ConfiguredIntention::Allowed && !ids.is_empty() {
            for id in &ids {
                if validate_hardware_id(id).is_ok() && !is_generic_storage_id(id) {
                    planned_allows.insert(id.clone());
                }
            }
        }

        let windows_policy = match configured_intention {
            ConfiguredIntention::ExplicitDeny => {
                if ids.is_empty() {
                    WindowsPolicyStatus::Unsupported
                } else if ids.iter().all(|id| observed.active_denies.contains(id))
                    && observed.retroactive == retroactive
                {
                    WindowsPolicyStatus::Applied
                } else {
                    WindowsPolicyStatus::NotApplied
                }
            }
            ConfiguredIntention::Allowed => {
                if ids.is_empty() {
                    WindowsPolicyStatus::NotApplied
                } else if ids.iter().all(|id| observed.active_allows.contains(id))
                    && (enforcement_mode == PolicyEnforcementMode::DefaultAllow || observed.layered)
                {
                    WindowsPolicyStatus::Applied
                } else {
                    WindowsPolicyStatus::NotApplied
                }
            }
            ConfiguredIntention::Disabled => WindowsPolicyStatus::NotApplied,
        };

        let mut device_outcome = DeviceOutcomeStatus::NotConnected;
        let expected_allowed = configured_intention == ConfiguredIntention::Allowed
            && (enforcement_mode == PolicyEnforcementMode::DefaultAllow || !ids.is_empty());
        for dev in inventory {
            if dev.present != Some(true) || !is_usb_disk_brand_candidate(dev, &index) {
                continue;
            }
            if dev_matches_brand_strict(dev, brand, &ids, &index, Some(policy), catalog) {
                let single_outcome = if dev.problem_code == Some(28) {
                    if expected_allowed {
                        let denied_in_windows = evaluate_install(snap, dev).is_prevented()
                            || ids.iter().any(|id| observed.active_denies.contains(id))
                            || dev
                                .hardware_ids
                                .iter()
                                .any(|h| observed.active_denies.contains(&h.to_ascii_uppercase()));
                        if denied_in_windows {
                            DeviceOutcomeStatus::InstallationDenied
                        } else {
                            DeviceOutcomeStatus::DriverRecoveryNeeded
                        }
                    } else if is_device_install_denied_verified(dev, &index, captured, &observed) {
                        DeviceOutcomeStatus::InstallationDenied
                    } else if correlated_storage_accessible(dev, Some(&index)) {
                        DeviceOutcomeStatus::Accessible
                    } else {
                        DeviceOutcomeStatus::Unknown
                    }
                } else if dev.problem_code == Some(1) {
                    DeviceOutcomeStatus::Unknown
                } else {
                    DeviceOutcomeStatus::Accessible
                };
                device_outcome =
                    aggregate_device_outcome(device_outcome, single_outcome, expected_allowed);
            }
        }

        manufacturer_views.push(ManufacturerPolicyView {
            brand_id: brand.id.clone(),
            display_name: brand.display_name.clone(),
            aliases: brand.aliases.clone(),
            configured_intention,
            identity_coverage: coverage,
            hardware_ids: ids,
            candidate_identifiers: resolved.candidate_views,
            live_hardware_ids: resolved.live_hardware_ids,
            connected_count: resolved.connected_count,
            windows_policy,
            device_outcome,
            notes,
        });
    }

    // Additive Device-Level Overrides (deny & allow)
    let mut device_override_views = Vec::new();
    for d_rule in &inner_policy.denied_devices {
        if !d_rule.enabled {
            continue;
        }
        let hw_upper = d_rule.hardware_id.trim().to_ascii_uppercase();
        let has_valid_inst = d_rule
            .instance_id
            .as_deref()
            .is_some_and(validate_instance_id);
        let skip_hw_for_layer1_override = has_valid_inst && planned_allows.contains(&hw_upper);
        if !skip_hw_for_layer1_override
            && validate_hardware_id(&hw_upper).is_ok()
            && !is_generic_storage_id(&hw_upper)
        {
            planned_denies.insert(hw_upper.clone());
        }
        if let Some(inst) = d_rule.instance_id.as_deref() {
            let iu = inst.trim().to_ascii_uppercase();
            if validate_instance_id(&iu) {
                deny_instance_ids.insert(iu);
            }
        }

        let mut outcome = DeviceOutcomeStatus::NotConnected;
        for dev in inventory {
            if !is_manageable_usb_storage_node(dev, &index) {
                continue;
            }
            let is_match = d_rule
                .instance_id
                .as_deref()
                .is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
                || dev.has_id(&hw_upper);
            if is_match {
                let dev_inst_upper = dev.instance_id.trim().to_ascii_uppercase();
                if validate_instance_id(&dev_inst_upper) {
                    deny_instance_ids.insert(dev_inst_upper);
                }
                if !skip_hw_for_layer1_override {
                    for h in &dev.hardware_ids {
                        let h_upper = h.trim().to_ascii_uppercase();
                        if validate_hardware_id(&h_upper).is_ok()
                            && !is_generic_storage_id(&h_upper)
                            && (!has_valid_inst || !planned_allows.contains(&h_upper))
                        {
                            planned_denies.insert(h_upper);
                        }
                    }
                }
                if dev.present == Some(true) {
                    let single_outcome = if dev.problem_code == Some(28) {
                        if is_device_install_denied_verified(dev, &index, captured, &observed) {
                            DeviceOutcomeStatus::InstallationDenied
                        } else if correlated_storage_accessible(dev, Some(&index)) {
                            DeviceOutcomeStatus::Accessible
                        } else {
                            DeviceOutcomeStatus::Unknown
                        }
                    } else if dev.problem_code == Some(1) {
                        DeviceOutcomeStatus::Unknown
                    } else {
                        DeviceOutcomeStatus::Accessible
                    };
                    outcome = aggregate_device_outcome(outcome, single_outcome, false);
                }
            }
        }

        let windows_status = if observed.active_denies.contains(&hw_upper)
            || d_rule.instance_id.as_deref().is_some_and(|i| {
                observed
                    .active_deny_instances
                    .contains(&i.to_ascii_uppercase())
            }) {
            WindowsPolicyStatus::Applied
        } else {
            WindowsPolicyStatus::NotApplied
        };

        device_override_views.push(DeviceOverrideView {
            hardware_id: d_rule.hardware_id.clone(),
            instance_id: d_rule.instance_id.clone(),
            label: d_rule.label.clone(),
            denied: true,
            enabled: d_rule.enabled,
            windows_status,
            device_outcome: outcome,
        });
    }

    for a_rule in &inner_policy.allowed_devices {
        if !a_rule.enabled {
            continue;
        }
        let hw_upper = a_rule.hardware_id.trim().to_ascii_uppercase();
        if let Some(inst) = a_rule.instance_id.as_deref()
            && validate_instance_id(inst)
        {
            allow_instance_ids.insert(inst.trim().to_ascii_uppercase());
        }
        // When a device allow override carries an explicit instance_id alongside an existing
        // deny hardware ID rule, Layer 1 AllowInstanceIDs supersedes Layer 2 DenyDeviceIDs.
        let keep_hw_allow = a_rule.instance_id.is_none() || !planned_denies.contains(&hw_upper);
        if keep_hw_allow
            && validate_hardware_id(&hw_upper).is_ok()
            && !is_generic_storage_id(&hw_upper)
        {
            planned_allows.insert(hw_upper.clone());
        }

        let inst_applied = a_rule.instance_id.as_deref().is_some_and(|i| {
            observed
                .active_allow_instances
                .contains(&i.trim().to_ascii_uppercase())
        });
        let windows_status = if inst_applied || observed.active_allows.contains(&hw_upper) {
            WindowsPolicyStatus::Applied
        } else {
            WindowsPolicyStatus::NotApplied
        };

        let mut outcome = DeviceOutcomeStatus::NotConnected;
        for dev in inventory {
            if !is_manageable_usb_storage_node(dev, &index) {
                continue;
            }
            let is_match = a_rule
                .instance_id
                .as_deref()
                .is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
                || dev.has_id(&hw_upper);
            if is_match && dev.present == Some(true) {
                let single_outcome = match dev.problem_code {
                    Some(28) => DeviceOutcomeStatus::DriverRecoveryNeeded,
                    Some(1) => DeviceOutcomeStatus::Unknown,
                    _ => DeviceOutcomeStatus::Accessible,
                };
                outcome = aggregate_device_outcome(outcome, single_outcome, true);
            }
        }

        device_override_views.push(DeviceOverrideView {
            hardware_id: a_rule.hardware_id.clone(),
            instance_id: a_rule.instance_id.clone(),
            label: a_rule.label.clone(),
            denied: false,
            enabled: a_rule.enabled,
            windows_status,
            device_outcome: outcome,
        });
    }

    // Default-Deny vs Default-Allow Layer Compilation
    let mut deny_device_classes = Vec::new();
    let mut default_deny_coverage_gaps: Vec<String> = Vec::new();
    if enforcement_mode == PolicyEnforcementMode::DefaultDeny {
        deny_device_classes.push(DISK_DRIVE_CLASS_GUID.to_string());
        if !includes_non_present {
            default_deny_coverage_gaps.push(
                "Live device scan did not include non-present historical devices (IncludeNonPresent=false); previously installed offline USB drives cannot be audited for Layer 1/2 rules."
                    .into(),
            );
        }

        // Emit verified, non-generic hardware IDs for non-allowed (Disabled) catalog brands
        // so previously installed devices of unlisted/non-allowlisted brands are also blocked at
        // Layer 2 (`DenyDeviceIDs` + `DenyDeviceIDsRetroactive`) without making DiskDrive retroactive.
        for m in &manufacturer_views {
            if m.configured_intention == ConfiguredIntention::Disabled
                && m.identity_coverage != IdentityCoverage::Unknown
                && !m.hardware_ids.is_empty()
            {
                for id in &m.hardware_ids {
                    if validate_hardware_id(id).is_ok()
                        && !is_generic_storage_id(id)
                        && !planned_allows.contains(id)
                    {
                        planned_denies.insert(id.clone());
                    }
                }
            }
        }

        for dev in inventory {
            if is_internal_disk_instance(dev, &index) {
                allow_instance_ids.insert(dev.instance_id.trim().to_ascii_uppercase());
                continue;
            }
            if !is_manageable_usb_storage_node(dev, &index) {
                continue;
            }
            let dev_upper = dev.instance_id.trim().to_ascii_uppercase();
            if is_device_must_deny(
                dev,
                policy,
                catalog,
                &index,
                &manufacturer_views,
                enforcement_mode,
            ) {
                let mut added_specific_hwid = false;
                if validate_instance_id(&dev_upper) {
                    deny_instance_ids.insert(dev_upper);
                }
                let has_brand_conflict = dev_has_brand_conflict(dev, &index, Some(policy), catalog);
                if !has_brand_conflict {
                    for h in &dev.hardware_ids {
                        let hu = h.trim().to_ascii_uppercase();
                        if validate_hardware_id(&hu).is_ok()
                            && !is_generic_storage_id(&hu)
                            && !planned_allows.contains(&hu)
                        {
                            planned_denies.insert(hu);
                            added_specific_hwid = true;
                        }
                    }
                }
                if dev.present != Some(true) && !added_specific_hwid {
                    default_deny_coverage_gaps.push(format!(
                        "Non-present historical device '{}' has generic-only/no specific hardware IDs and relies solely on Layer 1/Layer 3 coverage (DenyDeviceClassesRetroactive remains 0 for system disk safety).",
                        dev.instance_id
                    ));
                }
            } else if validate_instance_id(&dev_upper)
                && inner_policy.allowed_devices.iter().any(|a| {
                    a.enabled
                        && a.instance_id
                            .as_deref()
                            .is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
                })
            {
                allow_instance_ids.insert(dev_upper);
            }
        }
    }

    // Strict overlap check between brand-level allows and denies
    let mut has_conflict = false;
    for m in &mut manufacturer_views {
        if m.configured_intention != ConfiguredIntention::Allowed {
            continue;
        }
        let mut conflicting_ids: Vec<String> = m
            .hardware_ids
            .iter()
            .filter(|id| planned_denies.contains(*id))
            .cloned()
            .collect();

        if let Some(brand) = inner_catalog.brands.iter().find(|b| b.id == m.brand_id) {
            for dev in inventory {
                if !dev_matches_brand_strict(
                    dev,
                    brand,
                    &m.hardware_ids,
                    &index,
                    Some(policy),
                    catalog,
                ) {
                    continue;
                }
                for dev_id in &dev.hardware_ids {
                    let dev_upper = dev_id.trim().to_ascii_uppercase();
                    if planned_denies.contains(&dev_upper) && !conflicting_ids.contains(&dev_upper)
                    {
                        conflicting_ids.push(dev_upper);
                    }
                }
            }
        }

        if !conflicting_ids.is_empty() {
            has_conflict = true;
            m.windows_policy = WindowsPolicyStatus::Conflict;
            m.notes = Some(format!(
                "Çakışma: Bu izinli üretici için tanımlanan kimlikler engelleme listesindeki kimliklerle çakışıyor: {}",
                conflicting_ids.join(", ")
            ));
        } else if m.hardware_ids.is_empty() {
            m.windows_policy = if enforcement_mode == PolicyEnforcementMode::DefaultDeny {
                WindowsPolicyStatus::Unsupported
            } else {
                WindowsPolicyStatus::NotApplied
            };
        } else {
            let is_complete_vendor_level_id = |s: &str| {
                (s.starts_with("USBSTOR\\DISK") && s.len() == 12 + 8)
                    || (s.starts_with("SCSI\\DISK") && s.len() == 9 + 8)
            };
            let matches_active_deny = m.hardware_ids.iter().any(|id| {
                observed.active_denies.iter().any(|ad| {
                    ad.eq_ignore_ascii_case(id)
                        || (is_complete_vendor_level_id(id) && ad.starts_with(id))
                        || (is_complete_vendor_level_id(ad) && id.starts_with(ad))
                })
            });
            if matches_active_deny {
                m.windows_policy = WindowsPolicyStatus::Conflict;
            } else if m
                .hardware_ids
                .iter()
                .all(|id| observed.active_allows.contains(id))
                && (enforcement_mode == PolicyEnforcementMode::DefaultAllow || observed.layered)
            {
                m.windows_policy = WindowsPolicyStatus::Applied;
            } else {
                m.windows_policy = WindowsPolicyStatus::NotApplied;
            }
        }
    }

    // Update Disabled manufacturer `windows_policy` status after all DefaultDeny brand and
    // connected-device IDs have been compiled into `planned_denies` and `deny_instance_ids`.
    for m in &mut manufacturer_views {
        if m.configured_intention != ConfiguredIntention::Disabled {
            continue;
        }
        if enforcement_mode != PolicyEnforcementMode::DefaultDeny {
            m.windows_policy = WindowsPolicyStatus::NotApplied;
            continue;
        }
        let has_disk_class = observed
            .active_deny_classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case(DISK_DRIVE_CLASS_GUID))
            && observed.layered
            && !observed.deny_device_classes_retroactive;
        let expected_ids: Vec<&String> =
            if m.identity_coverage != IdentityCoverage::Unknown && !m.hardware_ids.is_empty() {
                m.hardware_ids
                    .iter()
                    .filter(|id| planned_denies.contains(*id))
                    .collect()
            } else {
                Vec::new()
            };
        let ids_applied = expected_ids
            .iter()
            .all(|id| observed.active_denies.contains(*id))
            && (expected_ids.is_empty() || observed.retroactive == retroactive);
        let brand_opt = inner_catalog.brands.iter().find(|b| b.id == m.brand_id);
        let connected_instances_applied = brand_opt.is_none_or(|brand| {
            let matching_devs: Vec<&DeviceRecord> = inventory
                .iter()
                .filter(|dev| {
                    dev_matches_brand_strict(
                        dev,
                        brand,
                        &m.hardware_ids,
                        &index,
                        Some(policy),
                        catalog,
                    )
                })
                .collect();
            matching_devs.iter().all(|dev| {
                let iu = dev.instance_id.trim().to_ascii_uppercase();
                !deny_instance_ids.contains(&iu)
                    || (observed.active_deny_instances.contains(&iu)
                        && observed.deny_instance_ids_retroactive == retroactive)
            })
        });
        m.windows_policy = if has_disk_class && ids_applied && connected_instances_applied {
            WindowsPolicyStatus::Applied
        } else {
            WindowsPolicyStatus::NotApplied
        };
    }

    // Remove identical allow/deny overlap so Windows never sees contradictory same-layer IDs
    for d in &planned_denies {
        planned_allows.remove(d);
    }
    for d in &deny_instance_ids {
        allow_instance_ids.remove(d);
    }

    let deny_list: Vec<String> = planned_denies.into_iter().collect();
    let allow_list: Vec<String> = planned_allows.into_iter().collect();
    let allow_inst_list: Vec<String> = allow_instance_ids.into_iter().collect();
    let deny_inst_list: Vec<String> = deny_instance_ids.into_iter().collect();
    let layered = true;
    let deny_unspecified = false;
    let deny_device_classes_retroactive = false;
    let deny_instance_ids_retroactive = retroactive;

    // Fingerprint calculation
    let mut hasher = Sha256::new();
    hasher.update(match enforcement_mode {
        PolicyEnforcementMode::DefaultDeny => b"mode:default_deny\n".as_slice(),
        PolicyEnforcementMode::DefaultAllow => b"mode:default_allow\n".as_slice(),
    });
    for (tag, list) in [
        ("deny:", &deny_list),
        ("allow:", &allow_list),
        ("allow_inst:", &allow_inst_list),
        ("deny_inst:", &deny_inst_list),
        ("deny_cls:", &deny_device_classes),
    ] {
        for item in list {
            hasher.update(tag.as_bytes());
            hasher.update(item.as_bytes());
            hasher.update(b"\n");
        }
    }
    hasher.update(if retroactive {
        b"retro:1\n"
    } else {
        b"retro:0\n"
    });
    let full_hash = hash_to_hex(&hasher.finalize());
    let revision_id = if full_hash.len() >= 16 {
        full_hash[..16].to_string()
    } else {
        full_hash.clone()
    };

    let compiled = CompiledWindowsPolicy {
        revision_id: revision_id.clone(),
        enforcement_mode,
        allow_instance_ids: allow_inst_list.clone(),
        deny_instance_ids: deny_inst_list.clone(),
        deny_instance_ids_retroactive,
        deny_hardware_ids: deny_list.clone(),
        allow_hardware_ids: allow_list.clone(),
        deny_device_classes: deny_device_classes.clone(),
        deny_device_classes_retroactive,
        retroactive,
        layered,
        deny_unspecified,
        fingerprint: full_hash,
    };

    // Diff across all layers
    let (added_denies, _) = diff_sorted(&deny_list, &observed.active_denies);
    let is_rustward_managed_active = |id: &str| -> bool {
        if is_generic_storage_id(id) {
            return true;
        }
        let upper = id.trim().to_ascii_uppercase();
        if upper.starts_with("USBSTOR\\")
            || upper.starts_with("UASPSTOR\\")
            || upper.starts_with("SCSI\\DISK")
            || upper.starts_with("SCSI\\_____USB")
        {
            return true;
        }
        if manufacturer_views
            .iter()
            .any(|m| m.hardware_ids.iter().any(|h| h.eq_ignore_ascii_case(id)))
        {
            return true;
        }
        if inner_policy
            .denied_devices
            .iter()
            .chain(inner_policy.allowed_devices.iter())
            .any(|d| d.hardware_id.trim().eq_ignore_ascii_case(id))
        {
            return true;
        }
        if upper.starts_with("USB\\") {
            return catalog.catalog().brands.iter().any(|b| {
                b.identifiers.iter().any(|i| {
                    let val = i.value.trim().to_ascii_uppercase();
                    !val.is_empty()
                        && match i.kind {
                            rustward_core::catalog::IdentifierKind::UsbVid => {
                                upper.contains(&format!("VID_{val}"))
                            }
                            rustward_core::catalog::IdentifierKind::InquiryVendor => {
                                val.len() >= 4 && upper.contains(&val)
                            }
                            rustward_core::catalog::IdentifierKind::HardwareId => upper == val,
                        }
                })
            });
        }
        if inventory
            .iter()
            .any(|dev| is_manageable_usb_storage_node(dev, &index) && dev.has_id(id))
        {
            return true;
        }
        false
    };
    let removed_denies: Vec<String> = observed
        .active_denies
        .iter()
        .filter(|id| !deny_list.contains(id) && is_rustward_managed_active(id))
        .cloned()
        .collect();
    let retained_denies: Vec<String> = deny_list
        .iter()
        .filter(|id| observed.active_denies.contains(id))
        .cloned()
        .collect();

    let (added_allows, removed_allows) = diff_sorted(&allow_list, &observed.active_allows);
    let (added_allow_instances, removed_allow_instances) =
        diff_sorted(&allow_inst_list, &observed.active_allow_instances);
    let (added_deny_instances, removed_deny_instances) =
        diff_sorted(&deny_inst_list, &observed.active_deny_instances);
    let (added_deny_classes, removed_deny_classes) =
        diff_sorted(&deny_device_classes, &observed.active_deny_classes);

    let desired_has_any_rules = !deny_list.is_empty()
        || !allow_list.is_empty()
        || !allow_inst_list.is_empty()
        || !deny_inst_list.is_empty()
        || !deny_device_classes.is_empty();

    let expected_hw_retroactive = retroactive && !deny_list.is_empty();
    let expected_inst_retroactive = deny_instance_ids_retroactive && !deny_inst_list.is_empty();
    let flag_drift = observed.deny_unspecified
        || observed.deny_device_classes_retroactive
        || (desired_has_any_rules && !observed.layered)
        || (observed.retroactive != expected_hw_retroactive)
        || (observed.deny_instance_ids_retroactive != expected_inst_retroactive);

    let is_synchronized = added_denies.is_empty()
        && removed_denies.is_empty()
        && added_allows.is_empty()
        && removed_allows.is_empty()
        && added_allow_instances.is_empty()
        && removed_allow_instances.is_empty()
        && added_deny_instances.is_empty()
        && removed_deny_instances.is_empty()
        && added_deny_classes.is_empty()
        && removed_deny_classes.is_empty()
        && !flag_drift
        && !has_conflict;

    let is_applied = is_synchronized && observed.raw_gpo_present && desired_has_any_rules;

    let has_stale_allows_from_denied = manufacturer_views
        .iter()
        .any(|m| m.windows_policy == WindowsPolicyStatus::Conflict);

    // Stage 1-6 explicit runtime enforcement evaluation across ALL connected USB storage nodes.
    let mut verified_denied_devices: u32 = 0;
    let mut unverified_or_accessible_denied_devices: u32 = 0;
    let mut allowed_mismatch_count: u32 = 0;
    let mut any_connected_code_28 = false;
    for dev in inventory {
        if dev.present != Some(true) || !is_manageable_usb_storage_node(dev, &index) {
            continue;
        }
        if dev.problem_code == Some(28) {
            any_connected_code_28 = true;
        }
        if is_device_must_deny(
            dev,
            policy,
            catalog,
            &index,
            &manufacturer_views,
            enforcement_mode,
        ) {
            if is_device_install_denied_verified(dev, &index, captured, &observed) {
                verified_denied_devices += 1;
            } else {
                unverified_or_accessible_denied_devices += 1;
            }
        } else if dev.problem_code == Some(28) {
            allowed_mismatch_count += 1;
        }
    }
    for m in &manufacturer_views {
        if m.device_outcome == DeviceOutcomeStatus::DriverRecoveryNeeded
            || (m.configured_intention == ConfiguredIntention::Allowed
                && m.device_outcome == DeviceOutcomeStatus::InstallationDenied)
        {
            allowed_mismatch_count = allowed_mismatch_count.max(1);
        } else if (m.configured_intention == ConfiguredIntention::ExplicitDeny
            || (enforcement_mode == PolicyEnforcementMode::DefaultDeny
                && m.configured_intention == ConfiguredIntention::Disabled))
            && matches!(
                m.device_outcome,
                DeviceOutcomeStatus::Accessible | DeviceOutcomeStatus::Unknown
            )
        {
            unverified_or_accessible_denied_devices =
                unverified_or_accessible_denied_devices.max(1);
        }
    }
    for o in &device_override_views {
        if o.enabled
            && o.denied
            && matches!(
                o.device_outcome,
                DeviceOutcomeStatus::Accessible | DeviceOutcomeStatus::Unknown
            )
        {
            unverified_or_accessible_denied_devices =
                unverified_or_accessible_denied_devices.max(1);
        } else if o.enabled
            && !o.denied
            && matches!(
                o.device_outcome,
                DeviceOutcomeStatus::DriverRecoveryNeeded | DeviceOutcomeStatus::InstallationDenied
            )
        {
            allowed_mismatch_count = allowed_mismatch_count.max(1);
        }
    }

    let policy_planned = desired_has_any_rules;
    let any_rule_present_in_gpo = observed.raw_gpo_present
        && (!observed.active_denies.is_empty()
            || !observed.active_allows.is_empty()
            || !observed.active_allow_instances.is_empty()
            || !observed.active_deny_instances.is_empty()
            || !observed.active_deny_classes.is_empty());
    let policy_written =
        policy_planned && observed.raw_gpo_present && (is_synchronized || any_rule_present_in_gpo);
    let policy_readback_ok = policy_written
        && is_synchronized
        && !flag_drift
        && !has_conflict
        && !has_stale_allows_from_denied;
    let external_denial_observed = !policy_written && any_connected_code_28;
    let device_enforcement_verified = os_compat.supported
        && policy_readback_ok
        && allowed_mismatch_count == 0
        && unverified_or_accessible_denied_devices == 0
        && verified_denied_devices > 0
        && default_deny_coverage_gaps.is_empty();
    let enforcement_partial_or_unverified =
        (policy_planned || observed.raw_gpo_present || !default_deny_coverage_gaps.is_empty())
            && !device_enforcement_verified;

    let (stage_code, summary_tr, summary_en) = if external_denial_observed {
        (
            "external_denial_observed".to_owned(),
            "RustWard politikası Windows'a yazılmamışken harici veya önceden kalma bir kurulum engeli (Kod 28) gözlendi; bu durum RustWard koruması olarak doğrulanmaz."
                .to_owned(),
            "An external or pre-existing Windows installation denial (Code 28) was observed while no RustWard policy is active; this does not verify RustWard enforcement."
                .to_owned(),
        )
    } else if !policy_planned && !observed.raw_gpo_present {
        (
            "not_configured".to_owned(),
            "Henüz Windows DeviceInstall kısıtlama politikası yapılandırılmadı.".to_owned(),
            "No Windows DeviceInstall restriction policy is configured yet.".to_owned(),
        )
    } else if !policy_written {
        (
            "policy_planned".to_owned(),
            "Politika planlandı ancak henüz Windows Group Policy'ye yazılmadı.".to_owned(),
            "Policy planned but not yet written to Windows Group Policy.".to_owned(),
        )
    } else if !policy_readback_ok {
        (
            "policy_written".to_owned(),
            "Politika yazıldı ancak geri okuma doğrulaması başarısız veya Windows GPO kayması var."
                .to_owned(),
            "Policy written, but readback validation failed or Windows GPO drift detected."
                .to_owned(),
        )
    } else if device_enforcement_verified {
        (
            "device_enforcement_verified".to_owned(),
            format!(
                "Politika geri okundu ve {verified_denied_devices} engellenen USB aygıtında Windows engellemesi (Code 28 + SetupAPI 0xE0000248) doğrulandı."
            ),
            format!(
                "Policy readback succeeded and Windows block enforcement (Code 28 + SetupAPI 0xE0000248) was verified on {verified_denied_devices} denied USB device(s)."
            ),
        )
    } else if !os_compat.supported {
        let reason = os_compat
            .reason
            .clone()
            .unwrap_or_else(|| "Unsupported Windows edition or build.".into());
        (
            "enforcement_unverified".to_owned(),
            format!(
                "Windows sürüm/derleme uyumluluğu katmanlı DeviceInstall politikasını desteklemiyor: {reason}"
            ),
            format!(
                "Windows OS edition or build does not support verified layered DeviceInstall enforcement: {reason}"
            ),
        )
    } else if verified_denied_devices > 0
        && (unverified_or_accessible_denied_devices > 0
            || allowed_mismatch_count > 0
            || !default_deny_coverage_gaps.is_empty())
    {
        (
            "enforcement_partial".to_owned(),
            format!(
                "Kısmi doğrulama: {verified_denied_devices} aygıt engellendi ancak {unverified_or_accessible_denied_devices} engellenmesi gereken aygıt hâlâ erişilebilir/doğrulanmamış veya varsayılan-ret kapsam sınırlaması bulunuyor."
            ),
            format!(
                "Partial verification: {verified_denied_devices} device(s) denied, while {unverified_or_accessible_denied_devices} target device(s) remain accessible/unverified or DefaultDeny coverage gaps apply."
            ),
        )
    } else if unverified_or_accessible_denied_devices > 0 || allowed_mismatch_count > 0 {
        (
            "enforcement_unverified".to_owned(),
            format!(
                "Politika yazıldı ve geri okundu ancak {unverified_or_accessible_denied_devices} engellenmesi gereken bağlı USB aygıtı erişilebilir veya SetupAPI ile doğrulanmadı."
            ),
            format!(
                "Policy written and read back, but {unverified_or_accessible_denied_devices} connected target USB device(s) remain accessible or lack SetupAPI 0xE0000248 verification."
            ),
        )
    } else if !default_deny_coverage_gaps.is_empty() {
        (
            "enforcement_partial".to_owned(),
            "Varsayılan Ret politikası geri okundu ancak geçmiş/çevrimdışı aygıt taraması eksik veya genel kimlikli aygıt bulunduğundan kapsam kısmi."
                .to_owned(),
            default_deny_coverage_gaps.join(" "),
        )
    } else {
        (
            "policy_readback_ok".to_owned(),
            "Politika yazıldı ve Windows'tan geri okundu; şu anda bağlı engelli USB aygıtı olmadığından gerçek aygıt engellemesi henüz doğrulanmadı.".to_owned(),
            "Policy written and read back from Windows; no denied USB device is connected, so real device enforcement is not yet verified.".to_owned(),
        )
    };

    let verification = VerificationStagesView {
        policy_planned,
        policy_written,
        policy_readback_ok,
        device_enforcement_verified,
        enforcement_partial_or_unverified,
        external_denial_observed,
        stage_code,
        verified_denied_devices,
        unverified_or_accessible_denied_devices,
        summary_tr,
        summary_en,
    };

    let status = if has_conflict || has_stale_allows_from_denied {
        AuthoritativePolicyStatus::PartialDrift
    } else if !desired_has_any_rules && !observed.raw_gpo_present {
        AuthoritativePolicyStatus::NotConfigured
    } else if !observed.raw_gpo_present && desired_has_any_rules {
        AuthoritativePolicyStatus::PendingChanges
    } else if !is_synchronized {
        AuthoritativePolicyStatus::PartialDrift
    } else if device_enforcement_verified {
        AuthoritativePolicyStatus::VerifiedInWindows
    } else {
        AuthoritativePolicyStatus::AppliedToWindows
    };

    let diff = CompoundPolicyDiff {
        added_denies,
        removed_denies,
        retained_denies,
        added_allows,
        removed_allows,
        added_allow_instances,
        removed_allow_instances,
        added_deny_instances,
        removed_deny_instances,
        added_deny_classes,
        removed_deny_classes,
        flag_drift,
        is_synchronized,
    };

    let mut safety_checklist = match enforcement_mode {
        PolicyEnforcementMode::DefaultDeny => vec![
            "Disk 0 / VMware Virtual NVMe Disk (C:) sistem diski koruma altında — AllowInstanceIDs muafiyeti + DenyDeviceClassesRetroactive = 0".into(),
            "USB Klavye, Fare ve Giriş Aygıtları (HID) koruma altında — GPO kapsamı dışında".into(),
            "Varsayılan Ret (Allowlist) modunda yalnızca doğrulanmış izinli üretici donanım kimliklerine izin verilir".into(),
            "Genel depolama kimlikleri (GenDisk, USBSTOR\\Gen Disk, SCSI\\Disk, USB\\Class_08) asla AllowDeviceIDs içine yazılmaz".into(),
        ],
        PolicyEnforcementMode::DefaultAllow => vec![
            "Disk 0 / VMware Virtual NVMe Disk (C:) sistem diski koruma altında — GPO kapsamı dışında".into(),
            "USB Klavye, Fare ve Giriş Aygıtları (HID) koruma altında — GPO kapsamı dışında".into(),
            "Yalnızca doğrulanmış USBSTOR ve USB destekli UASP (SCSI) depolama donanım kimlikleri hedeflenir".into(),
            "Geniş kapsamlı DiskDrive sınıfı engelleme uygulanmaz".into(),
        ],
    };
    for gap in &default_deny_coverage_gaps {
        safety_checklist.push(format!("DefaultDeny coverage limitation: {gap}"));
    }

    let can_apply = if !os_compat.supported && desired_has_any_rules {
        false
    } else {
        match enforcement_mode {
            PolicyEnforcementMode::DefaultDeny => !has_conflict,
            PolicyEnforcementMode::DefaultAllow => {
                (desired_has_any_rules || observed.raw_gpo_present) && !has_conflict
            }
        }
    };

    let blocker_reason = if !os_compat.supported && desired_has_any_rules {
        let reason = os_compat
            .reason
            .clone()
            .unwrap_or_else(|| "Windows edition or build is unsupported for layered Device Installation Restrictions.".into());
        Some(LocalizedText::new(
            format!("Bu Windows ortamında katmanlı GPO politikası uygulanamaz: {reason}"),
            reason,
        ))
    } else if has_conflict {
        Some(LocalizedText::new(
            "Politika çakışması tespit edildi: İzinli üretici kimlikleri ile engellenen kimlikler çakışıyor.",
            "Policy conflict detected: Overlap between allowed manufacturer IDs and denied IDs.",
        ))
    } else if !can_apply {
        Some(LocalizedText::new(
            "Uygulanacak etkin üretici kuralı veya temizlenecek Windows GPO kaydı bulunmuyor.",
            "No active manufacturer rules to apply or Windows GPO state to clean.",
        ))
    } else {
        None
    };

    CompoundPolicyPlanView {
        revision_id,
        policy_version: inner_policy.policy_version,
        enforcement_mode,
        status,
        manufacturers: manufacturer_views,
        device_overrides: device_override_views,
        compiled,
        observed,
        diff,
        safety_checklist,
        can_apply,
        blocker_reason,
        os_supported: os_compat.supported,
        os_support_reason: os_compat.reason,
        is_applied,
        verification,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_install::RESTRICTIONS_KEY;
    use crate::policy_state::{RegData, ValueRef};
    use rustward_core::catalog::ManufacturerCatalog;
    use rustward_core::policy::{BrandRule, PolicyEnforcementMode, PolicyMode, WorkstationPolicy};

    fn sample_catalog() -> ValidatedCatalog {
        let json = include_str!("../../../config/manufacturer-catalog.json");
        let raw: ManufacturerCatalog = serde_json::from_str(json).unwrap();
        ValidatedCatalog::validate(raw).unwrap()
    }

    fn sample_policy(catalog: &ValidatedCatalog) -> ValidatedPolicy {
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 42,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: catalog.catalog().catalog_version.clone(),
            allowed_brands: vec![
                BrandRule {
                    brand_id: "sandisk".into(),
                    enabled: true,
                    note: None,
                },
                BrandRule {
                    brand_id: "tubitak".into(),
                    enabled: true,
                    note: None,
                },
            ],
            denied_brands: vec![
                BrandRule {
                    brand_id: "kingston".into(),
                    enabled: true,
                    note: None,
                },
                BrandRule {
                    brand_id: "seagate".into(),
                    enabled: true,
                    note: None,
                },
            ],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        ValidatedPolicy::validate(p, catalog).unwrap()
    }

    #[test]
    fn test_validate_hardware_id_security_guarantees() {
        assert!(validate_hardware_id("USBSTOR\\DiskKingstonDataTraveler_3.0____").is_ok());
        assert!(validate_hardware_id("USBSTOR\\DiskVendorC_ProductCode_____3.20").is_ok());
        assert!(validate_hardware_id("USBSTOR\\DiskSanDisk_").is_ok());

        // Must reject system disks
        assert!(validate_hardware_id("NVME\\DiskVMware_Virtual_NVMe_Disk_______").is_err());
        assert!(validate_hardware_id("SCSI\\DiskVMware__VMware_Virtual_S1.0").is_err());
        assert!(validate_hardware_id("PCI\\VEN_15AD&DEV_07F0").is_err());
        assert!(validate_hardware_id("IDE\\DiskVMware_Virtual_IDE_Hard_Drive___").is_err());

        // Must reject input devices
        assert!(validate_hardware_id("HID\\VID_0E0F&PID_0003").is_err());
        assert!(validate_hardware_id("USB\\VID_0E0F&PID_0002&MI_00_KBD").is_err());

        // Must reject wildcards and traversal
        assert!(validate_hardware_id("USBSTOR\\*").is_err());
        assert!(validate_hardware_id("USBSTOR\\..\\..\\etc").is_err());
        assert!(validate_hardware_id("").is_err());
    }

    #[test]
    fn test_compile_compound_policy_multiple_manufacturers() {
        let cat = sample_catalog();
        let pol = sample_policy(&cat);

        let plan = compile_compound_policy(&pol, &cat, &[], None, true);

        // Multiple denied manufacturers are present in compiled policy
        assert!(!plan.compiled.deny_hardware_ids.is_empty());
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id.contains("KINGSTON"))
        );
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id.contains("SEAGATE"))
        );

        // The unverified encrypted-USB profile has unknown identity coverage and does not emit unsafe rules
        let tubitak = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "tubitak")
            .unwrap();
        assert_eq!(tubitak.configured_intention, ConfiguredIntention::Allowed);
        assert_eq!(tubitak.identity_coverage, IdentityCoverage::Unknown);
        assert!(tubitak.hardware_ids.is_empty());

        // Plan safety checklist covers NVMe C: disk and HID devices
        assert!(
            plan.safety_checklist
                .iter()
                .any(|s| s.contains("NVMe Disk (C:)"))
        );
        assert!(
            plan.safety_checklist
                .iter()
                .any(|s| s.contains("Klavye, Fare"))
        );
    }

    #[test]
    fn test_is_generic_storage_id_and_validation() {
        assert!(is_generic_storage_id("USBSTOR\\GenDisk"));
        assert!(is_generic_storage_id("GenDisk"));
        assert!(is_generic_storage_id("USBSTOR\\Disk"));
        assert!(is_generic_storage_id("SCSI\\Disk"));
        assert!(is_generic_storage_id("USBSTOR\\RAW"));
        assert!(is_generic_storage_id("USB\\Class_08&SubClass_06&Prot_50"));
        assert!(is_generic_storage_id("USB\\Class_08"));

        assert!(!is_generic_storage_id(
            "USBSTOR\\DiskKingstonDataTraveler_3.0____"
        ));
        assert!(!is_generic_storage_id(
            "USBSTOR\\DiskVendorC_ProductCode_____3.20"
        ));
        assert!(!is_generic_storage_id("USB\\VID_0951&PID_1666"));
        assert!(!is_generic_storage_id("USB\\VID_346D&PID_5678"));

        // validate_hardware_id must reject generic storage IDs
        assert!(validate_hardware_id("USBSTOR\\GenDisk").is_err());
        assert!(validate_hardware_id("USBSTOR\\Disk").is_err());
        assert!(validate_hardware_id("USB\\Class_08").is_err());
    }

    #[test]
    fn test_vendorc_deny_to_allow_transition_purges_denies_and_preserves_kingston() {
        let mut raw: ManufacturerCatalog =
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json"))
                .unwrap();
        raw.reserved_generic_vendors.retain(|v| v != "VendorC");
        raw.brands.retain(|b| b.id != "vendorc");
        raw.brands.push(BrandEntry {
            id: "vendorc".into(),
            display_name: "VendorC".into(),
            aliases: vec!["VendorC".into()],
            identifiers: vec![
                rustward_core::catalog::BrandIdentifier {
                    kind: rustward_core::catalog::IdentifierKind::InquiryVendor,
                    value: "VendorC".into(),
                    verification: rustward_core::catalog::Verification::LabVerified,
                    source: "Test".into(),
                },
                rustward_core::catalog::BrandIdentifier {
                    kind: rustward_core::catalog::IdentifierKind::UsbVid,
                    value: "346D".into(),
                    verification: rustward_core::catalog::Verification::LabVerified,
                    source: "Test".into(),
                },
            ],
            candidate_identifiers: vec![],
            notes: None,
        });
        let cat = ValidatedCatalog::validate(raw).unwrap();

        // 1. Initial policy: both Kingston and VendorC are denied
        // 2. Transitioned policy: Kingston is denied, VendorC is allowed
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 43,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "vendorc".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        // Prior snapshot where both Kingston and VendorC were denied,
        // and a buggy previous run had also added USBSTOR\GenDisk to active denies
        let restr_key = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS";
        let deny_sub =
            "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\DENYDEVICEIDS";
        let mut snap = PolicySnapshot::default();
        snap.values
            .insert(ValueRef::new(restr_key, "DenyDeviceIDs"), RegData::Dword(1));
        snap.values.insert(
            ValueRef::new(deny_sub, "1"),
            RegData::Sz("USBSTOR\\DiskKingstonDataTraveler_3.0____".into()),
        );
        snap.values.insert(
            ValueRef::new(deny_sub, "2"),
            RegData::Sz("USBSTOR\\DiskVendorC_ProductCode_____3.20".into()),
        );
        snap.values.insert(
            ValueRef::new(deny_sub, "3"),
            RegData::Sz("USBSTOR\\GenDisk".into()),
        );

        let plan = compile_compound_policy(&pol, &cat, &[], Some(&snap), true);

        // USBSTOR\GenDisk must NOT be in compiled deny list
        assert!(
            !plan
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\GENDISK".to_string()),
            "USBSTOR\\GenDisk must never appear in compiled deny IDs"
        );

        // Kingston must remain denied
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id.contains("KINGSTON")),
            "Kingston must remain denied"
        );

        // VendorC must NOT be in compiled deny list
        assert!(
            !plan
                .compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id.contains("VENDORC")),
            "VendorC must be purged from deny list"
        );

        // VendorC must be listed in removed_denies
        assert!(
            plan.diff
                .removed_denies
                .iter()
                .any(|id| id.contains("VENDORC")),
            "VendorC must be in removed_denies"
        );

        // Generic USBSTOR\GenDisk must also be in removed_denies
        assert!(
            plan.diff
                .removed_denies
                .iter()
                .any(|id| id.contains("GENDISK")),
            "USBSTOR\\GenDisk must be in removed_denies"
        );

        // VendorC is configured as Allowed, but because the live Windows GPO still has VendorC in active_denies,
        // it accurately reports Conflict until the new policy is written to Windows!
        let vendorc = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "vendorc")
            .unwrap();
        assert_eq!(vendorc.configured_intention, ConfiguredIntention::Allowed);
        assert_eq!(vendorc.windows_policy, WindowsPolicyStatus::Conflict);

        // After the plan is applied to GPO (VendorC removed from active_denies, added to active_allows):
        let mut applied_snap = PolicySnapshot::default();
        applied_snap.values.insert(
            ValueRef::new(restr_key, "AllowDenyLayered"),
            RegData::Dword(1),
        );
        applied_snap.values.insert(
            ValueRef::new(restr_key, "DenyDeviceIDsRetroactive"),
            RegData::Dword(1),
        );
        applied_snap
            .values
            .insert(ValueRef::new(restr_key, "DenyDeviceIDs"), RegData::Dword(1));
        for (i, deny_id) in plan.compiled.deny_hardware_ids.iter().enumerate() {
            applied_snap.values.insert(
                ValueRef::new(deny_sub, &(i + 1).to_string()),
                RegData::Sz(deny_id.clone()),
            );
        }
        let allow_sub =
            "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\ALLOWDEVICEIDS";
        applied_snap.values.insert(
            ValueRef::new(restr_key, "AllowDeviceIDs"),
            RegData::Dword(1),
        );
        for (i, allow_id) in plan.compiled.allow_hardware_ids.iter().enumerate() {
            applied_snap.values.insert(
                ValueRef::new(allow_sub, &(i + 1).to_string()),
                RegData::Sz(allow_id.clone()),
            );
        }

        let applied_plan = compile_compound_policy(&pol, &cat, &[], Some(&applied_snap), true);
        let vendorc_applied = applied_plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "vendorc")
            .unwrap();
        assert_eq!(vendorc_applied.windows_policy, WindowsPolicyStatus::Applied);
        assert!(applied_plan.diff.is_synchronized);
        assert!(applied_plan.is_applied);
    }

    #[test]
    fn test_compiler_invariant_detects_conflict_between_allow_and_deny() {
        let cat = sample_catalog();

        // Policy where Sandisk is allowed, but an overlapping ID is injected into deny
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 44,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        // Snapshot has an active deny that matches Sandisk hardware ID
        let restr_key = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS";
        let deny_sub =
            "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\DENYDEVICEIDS";
        let mut snap = PolicySnapshot::default();
        snap.values
            .insert(ValueRef::new(restr_key, "DenyDeviceIDs"), RegData::Dword(1));
        snap.values.insert(
            ValueRef::new(deny_sub, "1"),
            RegData::Sz("USBSTOR\\DiskSanDisk_".into()),
        );

        let plan = compile_compound_policy(&pol, &cat, &[], Some(&snap), true);

        let sandisk = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "sandisk")
            .unwrap();
        assert_eq!(sandisk.configured_intention, ConfiguredIntention::Allowed);
        // Sandisk matches an active deny in Windows GPO -> MUST report Conflict!
        assert_eq!(sandisk.windows_policy, WindowsPolicyStatus::Conflict);
        assert!(!plan.diff.is_synchronized);
        assert!(!plan.is_applied);
    }

    #[test]
    fn test_device_outcome_driver_recovery_needed_when_allowed_device_has_code_28() {
        let mut raw: ManufacturerCatalog =
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json"))
                .unwrap();
        raw.reserved_generic_vendors.retain(|v| v != "VendorC");
        raw.brands.retain(|b| b.id != "vendorc");
        raw.brands.push(BrandEntry {
            id: "vendorc".into(),
            display_name: "VendorC".into(),
            aliases: vec!["VendorC".into()],
            identifiers: vec![
                rustward_core::catalog::BrandIdentifier {
                    kind: rustward_core::catalog::IdentifierKind::InquiryVendor,
                    value: "VendorC".into(),
                    verification: rustward_core::catalog::Verification::LabVerified,
                    source: "Test".into(),
                },
                rustward_core::catalog::BrandIdentifier {
                    kind: rustward_core::catalog::IdentifierKind::UsbVid,
                    value: "346D".into(),
                    verification: rustward_core::catalog::Verification::LabVerified,
                    source: "Test".into(),
                },
            ],
            candidate_identifiers: vec![],
            notes: None,
        });
        let cat = ValidatedCatalog::validate(raw).unwrap();
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 45,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "vendorc".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        // Inventory has VendorC device with problem_code = 28
        let dev = DeviceRecord {
            instance_id: "USBSTOR\\Disk&Ven_VendorC&Prod_ProductCode&Rev_3.20\\0123456789".into(),
            hardware_ids: vec![
                "USBSTOR\\DiskVendorC_ProductCode_____3.20".into(),
                "USB\\VID_346D&PID_5678".into(),
            ],
            compatible_ids: vec!["USBSTOR\\Disk".into()],
            class_guid: Some("{4d36e967-e325-11ce-bfc1-08002be10318}".into()),
            class_name: Some("DiskDrive".into()),
            enumerator: Some("USBSTOR".into()),
            service: Some("disk".into()),
            inf_manufacturer: Some("VendorC".into()),
            friendly_name: Some("VendorC ProductCode USB Device".into()),
            description: Some("Disk drive".into()),
            bus_reported_description: None,
            parent_instance_id: None,
            present: Some(true),
            problem_code: Some(28),
            ..DeviceRecord::default()
        };

        // GPO active denies are empty (VendorC is no longer denied by Windows)
        let plan = compile_compound_policy(&pol, &cat, &[dev], None, true);

        let vendorc = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "vendorc")
            .unwrap();
        assert_eq!(vendorc.configured_intention, ConfiguredIntention::Allowed);
        assert_eq!(
            vendorc.device_outcome,
            DeviceOutcomeStatus::DriverRecoveryNeeded
        );
    }

    #[test]
    fn test_sandisk_uasp_hardware_ids_and_transitions() {
        let raw: ManufacturerCatalog =
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json"))
                .unwrap();
        let cat = ValidatedCatalog::validate(raw).unwrap();

        // 1. Initial policy: Both Kingston and SanDisk are explicitly denied
        let p1 = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 50,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![],
            denied_brands: vec![
                BrandRule {
                    brand_id: "kingston".into(),
                    enabled: true,
                    note: None,
                },
                BrandRule {
                    brand_id: "sandisk".into(),
                    enabled: true,
                    note: None,
                },
            ],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol1 = ValidatedPolicy::validate(p1, &cat).unwrap();

        // Simulated SanDisk 3.2Gen1 UASP device as observed in lab
        let sandisk_dev = DeviceRecord {
            instance_id: "SCSI\\DISK&VEN__USB&PROD__SANDISK_3.2GEN1\\7&3AAEEFA6&0&000000".into(),
            hardware_ids: vec![
                "SCSI\\Disk_____USB_SanDisk_3.2Gen11.00".into(),
                "SCSI\\Disk_____USB_SanDisk_3.2Gen1".into(),
                "SCSI\\Disk_____USB".into(),
                "SCSI\\_____USB_SanDisk_3.2Gen11".into(),
            ],
            compatible_ids: vec!["SCSI\\Disk".into(), "SCSI\\RAW".into()],
            class_guid: Some("{4d36e967-e325-11ce-bfc1-08002be10318}".into()),
            class_name: Some("DiskDrive".into()),
            enumerator: Some("SCSI".into()),
            service: None,
            inf_manufacturer: Some("Compatible USB storage device".into()),
            friendly_name: Some("SanDisk 3.2Gen1 USB Device".into()),
            description: Some("Disk drive".into()),
            bus_reported_description: None,
            parent_instance_id: Some("USB\\VID_0781&PID_55A3\\TESTSERIAL00000001".into()),
            present: Some(true),
            problem_code: Some(28),
            ..DeviceRecord::default()
        };

        // Kingston device
        let kingston_dev = DeviceRecord {
            instance_id: "USBSTOR\\Disk&Ven_Kingston&Prod_DataTraveler_3.0\\001".into(),
            hardware_ids: vec![
                "USBSTOR\\DiskKingstonDataTraveler_3.0____".into(),
                "USBSTOR\\DiskKingston".into(),
            ],
            compatible_ids: vec!["USBSTOR\\Disk".into()],
            class_guid: Some("{4d36e967-e325-11ce-bfc1-08002be10318}".into()),
            class_name: Some("DiskDrive".into()),
            enumerator: Some("USBSTOR".into()),
            service: None,
            inf_manufacturer: Some("Kingston".into()),
            friendly_name: Some("Kingston DataTraveler 3.0 USB Device".into()),
            description: Some("Disk drive".into()),
            bus_reported_description: None,
            parent_instance_id: Some("USB\\VID_0951&PID_1666\\001".into()),
            present: Some(true),
            problem_code: Some(28),
            ..DeviceRecord::default()
        };

        let plan1 = compile_compound_policy(
            &pol1,
            &cat,
            &[sandisk_dev.clone(), kingston_dev.clone()],
            None,
            true,
        );

        // SanDisk denies must contain real UASP catalog/connected IDs and vendor-level HWIDs,
        // and must NEVER emit invalid/non-existent prefix guesses (`SCSI\Disk_____USB_SanDisk_`).
        assert!(
            !plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_".to_string())
        );
        assert!(
            !plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\_____USB_SANDISK_".to_string())
        );
        assert!(
            plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN11.00".to_string())
        );
        assert!(
            plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN1".to_string())
        );
        assert!(
            plan1
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKSANDISK_".to_string())
        );
        // Kingston denies must also be present
        assert!(
            plan1
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKKINGSTON".to_string())
        );

        // Strictly NO generic storage IDs in deny list
        assert!(
            !plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB".to_string())
        );
        assert!(
            !plan1
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK".to_string())
        );
        assert!(
            !plan1
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\GENDISK".to_string())
        );

        let sandisk_view1 = plan1
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "sandisk")
            .unwrap();
        assert_eq!(
            sandisk_view1.configured_intention,
            ConfiguredIntention::ExplicitDeny
        );
        // Without live GPO + SetupAPI 0xE0000248, Code 28 alone yields Unknown rather than InstallationDenied.
        assert_eq!(sandisk_view1.device_outcome, DeviceOutcomeStatus::Unknown);

        // 2. Transition policy: SanDisk becomes Allowed, Kingston stays ExplicitDeny
        let p2 = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 51,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol2 = ValidatedPolicy::validate(p2, &cat).unwrap();

        let plan2 = compile_compound_policy(
            &pol2,
            &cat,
            &[sandisk_dev.clone(), kingston_dev.clone()],
            None,
            true,
        );

        // SanDisk denies must be purged completely
        assert!(
            !plan2
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_".to_string())
        );
        assert!(
            !plan2
                .compiled
                .deny_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN1".to_string())
        );
        assert!(
            !plan2
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKSANDISK_".to_string())
        );

        // Kingston denies must be retained
        assert!(
            plan2
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKKINGSTON".to_string())
        );

        let sandisk_view2 = plan2
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "sandisk")
            .unwrap();
        assert_eq!(
            sandisk_view2.configured_intention,
            ConfiguredIntention::Allowed
        );
        assert_eq!(
            sandisk_view2.device_outcome,
            DeviceOutcomeStatus::DriverRecoveryNeeded
        );

        let kingston_view2 = plan2
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "kingston")
            .unwrap();
        assert_eq!(
            kingston_view2.configured_intention,
            ConfiguredIntention::ExplicitDeny
        );
        assert_eq!(kingston_view2.device_outcome, DeviceOutcomeStatus::Unknown);
    }

    #[test]
    fn v12_default_deny_allowlist_protects_internal_disks_and_blocks_unknowns() {
        let cat = sample_catalog();
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 60,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultDeny,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        let internal_nvme = DeviceRecord {
            instance_id: "SCSI\\DISK&VEN_NVME&PROD_VMWARE_VIRTUAL_S\\4&1000&0&000000".into(),
            hardware_ids: vec!["SCSI\\DiskNVMe____VMware_Virtual_S".into()],
            compatible_ids: vec!["GenDisk".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("SCSI".into()),
            bus_type: Some("NVMe".into()),
            is_system_disk: Some(true),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let hid_kbd = DeviceRecord {
            instance_id: "HID\\VID_046D&PID_C52B\\7&10".into(),
            hardware_ids: vec!["HID\\VID_046D&PID_C52B".into()],
            class_guid: Some("{745a17a0-74d3-11d0-b6fe-00a0c90f57da}".into()),
            enumerator: Some("HID".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let sandisk_usb = DeviceRecord {
            instance_id: "SCSI\\DISK&VEN__USB&PROD__SANDISK_3.2GEN1\\7&1&0&000000".into(),
            hardware_ids: vec![
                "SCSI\\Disk_____USB_SanDisk_3.2Gen1".into(),
                "GenDisk".into(),
            ],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("SCSI".into()),
            parent_instance_id: Some("USB\\VID_0781&PID_55A3\\AA01".into()),
            bus_type: Some("USB".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let unknown_usb = DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_ACME&PROD_MYSTERY_FLASH&REV_1.00\\9999".into(),
            hardware_ids: vec![
                "USBSTOR\\DiskACME____MYSTERY_FLASH___1.00".into(),
                "USBSTOR\\GenDisk".into(),
            ],
            compatible_ids: vec!["GenDisk".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_1234&PID_ABCD\\9999".into()),
            bus_type: Some("USB".into()),
            present: Some(true),
            problem_code: Some(28),
            ..DeviceRecord::default()
        };

        let inv = [internal_nvme, hid_kbd, sandisk_usb, unknown_usb];
        let plan = compile_compound_policy(&pol, &cat, &inv, None, false);

        assert_eq!(plan.enforcement_mode, PolicyEnforcementMode::DefaultDeny);
        assert!(plan.can_apply);
        assert_eq!(plan.status, AuthoritativePolicyStatus::PendingChanges);
        assert!(plan.compiled.layered);
        assert!(!plan.compiled.deny_unspecified);
        assert!(!plan.compiled.deny_device_classes_retroactive);
        assert_eq!(
            plan.compiled.deny_device_classes,
            vec![DISK_DRIVE_CLASS_GUID]
        );
        assert!(
            plan.compiled
                .allow_instance_ids
                .iter()
                .any(|i| i.contains("VMWARE"))
        );
        assert!(
            !plan
                .compiled
                .allow_instance_ids
                .iter()
                .any(|i| i.contains("ACME") || i.contains("SANDISK"))
        );
        assert!(
            plan.compiled
                .allow_hardware_ids
                .iter()
                .any(|h| h.contains("SANDISK"))
        );
        assert!(
            !plan
                .compiled
                .allow_hardware_ids
                .iter()
                .any(|h| is_generic_storage_id(h))
        );
        assert!(
            plan.compiled
                .deny_instance_ids
                .iter()
                .any(|i| i.contains("ACME"))
        );
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|h| h.contains("KINGSTON"))
        );
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|h| h.contains("ACME"))
        );

        // Synchronized registry readback transitions to VerifiedInWindows
        let restr = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS";
        let mut snap = PolicySnapshot::default()
            .with(restr, "AllowDenyLayered", RegData::Dword(1))
            .with(restr, "AllowInstanceIDs", RegData::Dword(1))
            .with(restr, "DenyInstanceIDs", RegData::Dword(1))
            .with(restr, "AllowDeviceIDs", RegData::Dword(1))
            .with(restr, "DenyDeviceIDs", RegData::Dword(1))
            .with(restr, "DenyDeviceClasses", RegData::Dword(1))
            .with(restr, "DenyDeviceClassesRetroactive", RegData::Dword(0));
        for (sub, list) in [
            ("AllowInstanceIDs", &plan.compiled.allow_instance_ids),
            ("DenyInstanceIDs", &plan.compiled.deny_instance_ids),
            ("AllowDeviceIDs", &plan.compiled.allow_hardware_ids),
            ("DenyDeviceIDs", &plan.compiled.deny_hardware_ids),
            ("DenyDeviceClasses", &plan.compiled.deny_device_classes),
        ] {
            for (idx, val) in list.iter().enumerate() {
                snap.values.insert(
                    ValueRef::new(&format!("{restr}\\{sub}"), &(idx + 1).to_string()),
                    RegData::Sz(val.clone()),
                );
            }
        }
        let synced = compile_compound_policy(&pol, &cat, &inv, Some(&snap), false);
        assert!(synced.diff.is_synchronized, "{:?}", synced.diff);
        // Without SetupAPI 0xE0000248 correlation, Code 28 alone cannot reach VerifiedInWindows.
        assert_eq!(synced.status, AuthoritativePolicyStatus::AppliedToWindows);

        let verified_cap = CapturedPolicy {
            captured_ms: 1,
            key_present: true,
            values: snap.clone(),
            setupapi_log_readable: true,
            setupapi_active_denials: vec![crate::policy_inspect::SetupApiDenialRecord {
                instance_id: inv[3].instance_id.clone(),
                section_start: Some("2026/11/14 10:00:00.000".into()),
                error_detail: Some("Error 0xe0000248".into()),
            }],
            ..CapturedPolicy::default()
        };
        let verified_sync = compile_compound_policy_with_capture(
            &pol,
            &cat,
            &inv,
            Some(&verified_cap),
            false,
            true,
        );
        assert_eq!(
            verified_sync.status,
            AuthoritativePolicyStatus::VerifiedInWindows,
            "verification={:?}, gaps={:?}, manufacturers_not_applied={:?}",
            verified_sync.verification,
            verified_sync.safety_checklist,
            verified_sync
                .manufacturers
                .iter()
                .filter(|m| m.windows_policy != WindowsPolicyStatus::Applied)
                .map(|m| (
                    &m.brand_id,
                    &m.configured_intention,
                    &m.windows_policy,
                    &m.device_outcome
                ))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn v12_tubitak_sir_and_aselsan_preserve_verbatim_candidates_and_never_promote_generics() {
        let cat = sample_catalog();
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 61,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultDeny,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![
                BrandRule {
                    brand_id: "tubitak-sir-secure-flash".into(),
                    enabled: true,
                    note: None,
                },
                BrandRule {
                    brand_id: "aselsan".into(),
                    enabled: true,
                    note: None,
                },
            ],
            denied_brands: vec![],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        let generic_stick = DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_UNKNOWN&PROD_FLASH\\123".into(),
            hardware_ids: vec!["USBSTOR\\Gen Disk".into()],
            compatible_ids: vec!["Gen Disk".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            friendly_name: Some("TÜBİTAK SIR Secure Flash".into()),
            parent_instance_id: Some("USB\\VID_DEAD&PID_BEEF\\123".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };

        let plan = compile_compound_policy(&pol, &cat, &[generic_stick], None, false);

        let sir = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "tubitak-sir-secure-flash")
            .unwrap();
        assert_eq!(sir.display_name, "TÜBİTAK SIR Secure Flash");
        assert_eq!(sir.identity_coverage, IdentityCoverage::Unknown);
        assert!(sir.hardware_ids.is_empty());
        assert_eq!(sir.candidate_identifiers.len(), 9);
        assert!(sir.candidate_identifiers.iter().all(|c| !c.promoted));
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "USBSTOR\\Disk TUBITAK SIR_Secure_Flash0100")
        );
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "USBSTOR\\Disk TUBITAK SIR Secure_Flash")
        );
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "USBSTOR\\Disk TUBITAK")
        );
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "USBSTOR\\TUBITAK_SIR_Secure_Flash0")
        );
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "TUBITAK_SIR_Secure_Flash0")
        );
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "USBSTOR\\Gen Disk")
        );
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "GISA"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "POLA"));
        assert!(
            sir.candidate_identifiers
                .iter()
                .any(|c| c.value == "Gen Disk")
        );

        let aselsan = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "aselsan")
            .unwrap();
        assert_eq!(aselsan.identity_coverage, IdentityCoverage::Unknown);
        assert!(aselsan.hardware_ids.is_empty());

        // Critical invariant: AllowDeviceIDs must NEVER contain Gen Disk / USBSTOR\Gen Disk / gisa / pola
        assert!(plan.compiled.allow_hardware_ids.is_empty());
    }

    #[test]
    fn v12_1_default_deny_emits_disabled_brand_ids_and_layer1_override_precedence() {
        use rustward_core::policy::DeviceRule;

        let cat = sample_catalog();
        // Configure DefaultDeny with Kingston explicitly allowed, SanDisk left disabled/unlisted,
        // and a single Kingston instance explicitly denied at Layer 1.
        let blocked_kingston_instance =
            "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_\\KINGSTON_REVOKED_01&0";
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 70,
            mode: PolicyMode::Enforce,
            enforcement_mode: PolicyEnforcementMode::DefaultDeny,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![],
            denied_devices: vec![DeviceRule {
                hardware_id: "USBSTOR\\DiskKingstonDataTraveler_3.0____".into(),
                instance_id: Some(blocked_kingston_instance.into()),
                label: Some("Revoked Kingston Unit".into()),
                enabled: true,
                note: None,
            }],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        let revoked_unit = DeviceRecord {
            instance_id: blocked_kingston_instance.into(),
            hardware_ids: vec!["USBSTOR\\DiskKingstonDataTraveler_3.0____".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_0951&PID_1666\\KINGSTON_REVOKED_01".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let unlisted_stick = DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_LEXAR&PROD_JUMPDRIVE\\LEXAR_01&0".into(),
            hardware_ids: vec!["USBSTOR\\DiskLexar___JumpDrive_______".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_05DC&PID_A81D\\LEXAR_01".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };

        let plan = compile_compound_policy(&pol, &cat, &[revoked_unit, unlisted_stick], None, true);

        assert!(plan.compiled.layered);
        assert!(!plan.compiled.deny_device_classes_retroactive);
        assert!(plan.compiled.retroactive);
        assert!(plan.compiled.deny_instance_ids_retroactive);
        // Layer 1 override cleanly targets only the revoked instance without creating a Layer 2 conflict.
        assert!(
            plan.compiled
                .deny_instance_ids
                .iter()
                .any(|id| id == blocked_kingston_instance)
        );
        assert!(
            !plan
                .compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id == "USBSTOR\\DiskKingstonDataTraveler_3.0____")
        );
        assert!(
            !plan
                .manufacturers
                .iter()
                .any(|m| m.windows_policy == WindowsPolicyStatus::Conflict)
        );
        // Unlisted connected stick must also be targeted via DenyInstanceIDs.
        assert!(
            plan.compiled
                .deny_instance_ids
                .iter()
                .any(|id| id.contains("LEXAR_01"))
        );
        // Disabled catalog manufacturer SanDisk (not allowed) must emit its verified non-generic IDs.
        assert!(
            plan.compiled
                .deny_hardware_ids
                .iter()
                .any(|id| id.to_ascii_uppercase().contains("SANDISK"))
        );
    }

    #[test]
    fn v12_1_honest_five_stage_verification_matrix() {
        use crate::device_install::RESTRICTIONS_KEY;

        let cat = sample_catalog();
        let p = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 71,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultDeny,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let pol = ValidatedPolicy::validate(p, &cat).unwrap();

        let mk_kingston = |problem_code: Option<u32>| DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0\\K1&0".into(),
            hardware_ids: vec!["USBSTOR\\DiskKingstonDataTraveler_3.0____".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_0951&PID_1666\\K1".into()),
            present: Some(true),
            problem_code,
            ..DeviceRecord::default()
        };
        let mk_other_denied = |problem_code: Option<u32>| DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_GENERIC&PROD_OTHER\\O1&0".into(),
            hardware_ids: vec!["USBSTOR\\DiskOther___Stick___________".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_CAFE&PID_1111\\O1".into()),
            present: Some(true),
            problem_code,
            ..DeviceRecord::default()
        };

        // Stage 1: Policy planned only (no Windows GPO present).
        let planned = compile_compound_policy(&pol, &cat, &[mk_kingston(None)], None, true);
        assert!(planned.verification.policy_planned);
        assert!(!planned.verification.policy_written);
        assert!(!planned.verification.policy_readback_ok);
        assert!(!planned.verification.device_enforcement_verified);
        assert_eq!(planned.verification.stage_code, "policy_planned");
        assert_eq!(planned.status, AuthoritativePolicyStatus::PendingChanges);

        let build_gpo = |c: &CompiledWindowsPolicy| {
            let mut s = PolicySnapshot::default()
                .with(RESTRICTIONS_KEY, "AllowDenyLayered", RegData::Dword(1))
                .with(
                    RESTRICTIONS_KEY,
                    "DenyDeviceClassesRetroactive",
                    RegData::Dword(0),
                );
            if !c.deny_hardware_ids.is_empty() {
                s = s.with(
                    RESTRICTIONS_KEY,
                    "DenyDeviceIDsRetroactive",
                    RegData::Dword(if c.retroactive { 1 } else { 0 }),
                );
            }
            if !c.deny_instance_ids.is_empty() {
                s = s.with(
                    RESTRICTIONS_KEY,
                    "DenyInstanceIDsRetroactive",
                    RegData::Dword(if c.deny_instance_ids_retroactive {
                        1
                    } else {
                        0
                    }),
                );
            }
            for (flag, list_name, items) in [
                (true, "AllowDeviceIDs", &c.allow_hardware_ids),
                (true, "DenyDeviceIDs", &c.deny_hardware_ids),
                (true, "AllowInstanceIDs", &c.allow_instance_ids),
                (true, "DenyInstanceIDs", &c.deny_instance_ids),
                (true, "DenyDeviceClasses", &c.deny_device_classes),
            ] {
                if flag && !items.is_empty() {
                    s = s.with(RESTRICTIONS_KEY, list_name, RegData::Dword(1));
                    for (i, id) in items.iter().enumerate() {
                        s = s.with(
                            &format!("{RESTRICTIONS_KEY}\\{list_name}"),
                            &(i + 1).to_string(),
                            RegData::Sz(id.clone()),
                        );
                    }
                }
            }
            s
        };

        let ref_empty = compile_compound_policy(&pol, &cat, &[], None, true);
        let gpo_snap = build_gpo(&ref_empty.compiled);

        // Stage 2: Policy written, but DenyDeviceIDsRetroactive flag drifted (readback NOT ok).
        let drifted_snap = gpo_snap.clone().with(
            RESTRICTIONS_KEY,
            "DenyDeviceIDsRetroactive",
            RegData::Dword(0),
        );
        let written_drift = compile_compound_policy(&pol, &cat, &[], Some(&drifted_snap), true);
        assert!(written_drift.verification.policy_written);
        assert!(!written_drift.verification.policy_readback_ok);
        assert!(!written_drift.verification.device_enforcement_verified);
        assert_eq!(written_drift.verification.stage_code, "policy_written");
        assert_eq!(
            written_drift.status,
            AuthoritativePolicyStatus::PartialDrift
        );

        // Stage 3: Policy written & readback OK, but 0 denied target USB drives attached.
        let readback_no_target = compile_compound_policy(&pol, &cat, &[], Some(&gpo_snap), true);
        assert!(readback_no_target.verification.policy_readback_ok);
        assert!(!readback_no_target.verification.device_enforcement_verified);
        assert_eq!(
            readback_no_target.verification.stage_code,
            "policy_readback_ok"
        );
        assert_eq!(
            readback_no_target.status,
            AuthoritativePolicyStatus::AppliedToWindows
        );

        // Stage 5a: Denied target attached and still accessible -> enforcement_unverified.
        let one_dev = vec![mk_kingston(None)];
        let ref_one = compile_compound_policy(&pol, &cat, &one_dev, None, true);
        let gpo_one = build_gpo(&ref_one.compiled);
        let unverified = compile_compound_policy(&pol, &cat, &one_dev, Some(&gpo_one), true);
        assert!(!unverified.verification.device_enforcement_verified);
        assert!(unverified.verification.enforcement_partial_or_unverified);
        assert_eq!(unverified.verification.stage_code, "enforcement_unverified");
        assert_eq!(
            unverified.status,
            AuthoritativePolicyStatus::AppliedToWindows
        );

        // Include instance IDs matching the 2-device snapshot so diff stays synchronized.
        let two_devs = vec![mk_kingston(Some(28)), mk_other_denied(None)];
        let ref_two = compile_compound_policy(&pol, &cat, &two_devs, None, true);
        let gpo_two = build_gpo(&ref_two.compiled);

        // Without readable SetupAPI + 0xE0000248, even Code 28 stays unverified!
        let code28_no_setupapi =
            compile_compound_policy(&pol, &cat, &two_devs, Some(&gpo_two), true);
        assert!(!code28_no_setupapi.verification.device_enforcement_verified);
        assert_eq!(
            code28_no_setupapi.status,
            AuthoritativePolicyStatus::AppliedToWindows
        );

        let setupapi_for = |devs: &[&DeviceRecord]| CapturedPolicy {
            captured_ms: 1,
            key_present: true,
            values: gpo_two.clone(),
            setupapi_log_readable: true,
            setupapi_active_denials: devs
                .iter()
                .map(|d| crate::policy_inspect::SetupApiDenialRecord {
                    instance_id: d.instance_id.clone(),
                    section_start: Some("2026/11/14 10:00:00.000".into()),
                    error_detail: Some("Error 0xe0000248".into()),
                })
                .collect(),
            ..CapturedPolicy::default()
        };

        // Stage 5b: 1 verified blocked (Code 28 + SetupAPI), 1 still accessible -> enforcement_partial.
        let cap_partial = setupapi_for(&[&two_devs[0]]);
        let partial = compile_compound_policy_with_capture(
            &pol,
            &cat,
            &two_devs,
            Some(&cap_partial),
            true,
            true,
        );
        assert!(!partial.verification.device_enforcement_verified);
        assert!(partial.verification.enforcement_partial_or_unverified);
        assert_eq!(partial.verification.verified_denied_devices, 1);
        assert_eq!(
            partial.verification.unverified_or_accessible_denied_devices,
            1
        );
        assert_eq!(partial.verification.stage_code, "enforcement_partial");
        assert_eq!(partial.status, AuthoritativePolicyStatus::AppliedToWindows);

        // Stage 4: Both denied targets have Code 28 + SetupAPI 0xE0000248 + no active storage -> VerifiedInWindows!
        let all_blocked = vec![mk_kingston(Some(28)), mk_other_denied(Some(28))];
        let cap_all = setupapi_for(&[&all_blocked[0], &all_blocked[1]]);
        let verified = compile_compound_policy_with_capture(
            &pol,
            &cat,
            &all_blocked,
            Some(&cap_all),
            true,
            true,
        );
        assert!(verified.verification.device_enforcement_verified);
        assert!(!verified.verification.enforcement_partial_or_unverified);
        assert_eq!(verified.verification.verified_denied_devices, 2);
        assert_eq!(
            verified
                .verification
                .unverified_or_accessible_denied_devices,
            0
        );
        assert_eq!(
            verified.verification.stage_code,
            "device_enforcement_verified"
        );
        assert_eq!(
            verified.status,
            AuthoritativePolicyStatus::VerifiedInWindows
        );
    }

    #[test]
    fn v122_external_denial_and_os_gate_and_drift_and_aggregation_and_default_deny_regressions() {
        let cat = sample_catalog();
        let kingston_only = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-V122".into(),
            policy_version: 1,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![],
            denied_brands: vec![BrandRule {
                brand_id: "kingston".into(),
                enabled: true,
                note: None,
            }],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let empty_policy = WorkstationPolicy {
            denied_brands: vec![],
            ..kingston_only.clone()
        };
        let pol = ValidatedPolicy::validate(kingston_only, &cat).unwrap();
        let empty_pol = ValidatedPolicy::validate(empty_policy, &cat).unwrap();

        let mk_k = |inst: &str, problem: Option<u32>, svc: Option<&str>, letters: Vec<&str>| {
            DeviceRecord {
                instance_id: inst.into(),
                hardware_ids: vec!["USBSTOR\\DiskKingstonDataTraveler_3.0____".into()],
                class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
                enumerator: Some("USBSTOR".into()),
                parent_instance_id: Some("USB\\VID_0951&PID_1666\\K".into()),
                service: svc.map(str::to_string),
                drive_letters: letters.into_iter().map(str::to_string).collect(),
                present: Some(true),
                problem_code: problem,
                ..DeviceRecord::default()
            }
        };

        // 1. Item 1: External Code 28 denial without active RustWard GPO must never fabricate stages.
        let blocked_k = mk_k("USBSTOR\\DISK&VEN_KINGSTON\\K1", Some(28), None, vec![]);
        let ext_plan = compile_compound_policy_with_capture(
            &empty_pol,
            &cat,
            std::slice::from_ref(&blocked_k),
            None,
            true,
            true,
        );
        assert!(ext_plan.verification.external_denial_observed);
        assert!(!ext_plan.verification.policy_planned);
        assert!(!ext_plan.verification.policy_written);
        assert!(!ext_plan.verification.policy_readback_ok);
        assert!(!ext_plan.verification.device_enforcement_verified);
        assert_eq!(ext_plan.verification.stage_code, "external_denial_observed");
        assert_eq!(ext_plan.status, AuthoritativePolicyStatus::NotConfigured);

        let staged_ext = compile_compound_policy_with_capture(
            &pol,
            &cat,
            std::slice::from_ref(&blocked_k),
            None,
            true,
            true,
        );
        assert!(staged_ext.verification.external_denial_observed);
        assert!(staged_ext.verification.policy_planned);
        assert!(!staged_ext.verification.policy_written);
        assert!(!staged_ext.verification.device_enforcement_verified);
        assert_eq!(staged_ext.status, AuthoritativePolicyStatus::PendingChanges);

        // 2. Item 7: Two present Kingston units (one Code 28 + SetupAPI, one Accessible) -> Accessible!
        let accessible_k = mk_k(
            "USBSTOR\\DISK&VEN_KINGSTON\\K2",
            None,
            Some("disk"),
            vec!["E:"],
        );
        let both_inv = [blocked_k.clone(), accessible_k];
        let plan_ref = compile_compound_policy(&pol, &cat, &both_inv, None, true);
        let mut gpo_snap = PolicySnapshot::default()
            .with(RESTRICTIONS_KEY, "AllowDenyLayered", RegData::Dword(1))
            .with(
                RESTRICTIONS_KEY,
                "DenyDeviceIDsRetroactive",
                RegData::Dword(1),
            )
            .with(RESTRICTIONS_KEY, "DenyDeviceIDs", RegData::Dword(1))
            .with(
                RESTRICTIONS_KEY,
                "DenyInstanceIDsRetroactive",
                RegData::Dword(1),
            )
            .with(RESTRICTIONS_KEY, "DenyInstanceIDs", RegData::Dword(1))
            .with(
                RESTRICTIONS_KEY,
                "DenyDeviceClassesRetroactive",
                RegData::Dword(0),
            );
        for (idx, id) in plan_ref.compiled.deny_hardware_ids.iter().enumerate() {
            gpo_snap = gpo_snap.with(
                &format!("{RESTRICTIONS_KEY}\\DenyDeviceIDs"),
                &(idx + 1).to_string(),
                RegData::Sz(id.clone()),
            );
        }
        for (idx, id) in plan_ref.compiled.deny_instance_ids.iter().enumerate() {
            gpo_snap = gpo_snap.with(
                &format!("{RESTRICTIONS_KEY}\\DenyInstanceIDs"),
                &(idx + 1).to_string(),
                RegData::Sz(id.clone()),
            );
        }
        let synced_cap = CapturedPolicy {
            captured_ms: 1,
            key_present: true,
            values: gpo_snap.clone(),
            setupapi_log_readable: true,
            setupapi_active_denials: vec![crate::policy_inspect::SetupApiDenialRecord {
                instance_id: blocked_k.instance_id.clone(),
                section_start: Some("2026/11/14 10:00:00.000".into()),
                error_detail: Some("Error 0xe0000248".into()),
            }],
            ..CapturedPolicy::default()
        };
        let multi_plan = compile_compound_policy_with_capture(
            &pol,
            &cat,
            &both_inv,
            Some(&synced_cap),
            true,
            true,
        );
        let k_view = multi_plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "kingston")
            .unwrap();
        assert_eq!(k_view.device_outcome, DeviceOutcomeStatus::Accessible);
        assert!(!multi_plan.verification.device_enforcement_verified);

        // Two present Kingston units (one Code 28 + SetupAPI, one Code 28 WITHOUT SetupAPI) -> Unknown!
        let mut unverified_k = mk_k("USBSTOR\\DISK&VEN_KINGSTON\\K2", Some(28), None, vec![]);
        unverified_k.parent_instance_id = Some("USB\\VID_0951&PID_1666\\K2_PARENT".into());
        let mixed_inv = [blocked_k.clone(), unverified_k];
        let mixed_plan = compile_compound_policy_with_capture(
            &pol,
            &cat,
            &mixed_inv,
            Some(&synced_cap),
            true,
            true,
        );
        let k_mixed = mixed_plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "kingston")
            .unwrap();
        assert_eq!(k_mixed.device_outcome, DeviceOutcomeStatus::Unknown);
        assert!(!mixed_plan.verification.device_enforcement_verified);

        // 3. Item 3: Unsupported OS (Windows Home 0x65 or old build 19045.1150) blocks apply and VerifiedInWindows!
        let home_cap = CapturedPolicy {
            values: gpo_snap.clone(),
            os: crate::policy_inspect::OsFacts {
                is_windows: true,
                major: Some(10),
                minor: Some(0),
                build: Some(19045),
                ubr: Some(5011),
                product_type: Some(0x65),
            },
            setupapi_log_readable: true,
            setupapi_active_denials: synced_cap.setupapi_active_denials.clone(),
            key_present: true,
            ..CapturedPolicy::default()
        };
        let home_plan = compile_compound_policy_with_capture(
            &pol,
            &cat,
            std::slice::from_ref(&blocked_k),
            Some(&home_cap),
            true,
            true,
        );
        assert!(!home_plan.os_supported);
        assert!(!home_plan.can_apply);
        assert!(!home_plan.verification.device_enforcement_verified);
        assert_ne!(
            home_plan.status,
            AuthoritativePolicyStatus::VerifiedInWindows
        );

        // 4. Item 8: Leftover retroactive flag when deny_list is empty triggers flag_drift!
        let drift_snap = PolicySnapshot::default()
            .with(RESTRICTIONS_KEY, "AllowDenyLayered", RegData::Dword(1))
            .with(
                RESTRICTIONS_KEY,
                "DenyDeviceIDsRetroactive",
                RegData::Dword(1),
            )
            .with(
                RESTRICTIONS_KEY,
                "DenyDeviceClassesRetroactive",
                RegData::Dword(0),
            );
        let drift_cap = CapturedPolicy {
            key_present: true,
            values: drift_snap,
            ..CapturedPolicy::default()
        };
        let drift_plan = compile_compound_policy_with_capture(
            &empty_pol,
            &cat,
            &[],
            Some(&drift_cap),
            true,
            true,
        );
        assert!(drift_plan.diff.flag_drift);
        assert!(!drift_plan.diff.is_synchronized);

        // 5. Item 6: DefaultDeny coverage limitations & safety invariants
        let dd_raw = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-DD".into(),
            policy_version: 2,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultDeny,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![BrandRule {
                brand_id: "sandisk".into(),
                enabled: true,
                note: None,
            }],
            denied_brands: vec![],
            denied_devices: vec![],
            allowed_devices: vec![],
        };
        let dd_pol = ValidatedPolicy::validate(dd_raw, &cat).unwrap();
        let nonpresent_generic = DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_UNKNOWN&PROD_GENERIC\\NP1".into(),
            hardware_ids: vec!["GenDisk".into(), "USBSTOR\\GenDisk".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            parent_instance_id: Some("USB\\VID_DEAD&PID_BEEF\\NP1".into()),
            bus_type: Some("USB".into()),
            present: Some(false),
            ..DeviceRecord::default()
        };
        let dd_gap_plan = compile_compound_policy_with_capture(
            &dd_pol,
            &cat,
            &[nonpresent_generic],
            None,
            false,
            false,
        );
        assert!(!dd_gap_plan.compiled.deny_device_classes_retroactive);
        assert!(dd_gap_plan.verification.enforcement_partial_or_unverified);
        assert!(
            !dd_gap_plan
                .compiled
                .allow_hardware_ids
                .iter()
                .any(|h| is_generic_storage_id(h))
        );
        // Check Item 10: TÜBİTAK SIR 9 candidate strings verbatim & GISA/POLA/Gen Disk unpromoted & ASELSAN empty
        let tubitak = dd_gap_plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "tubitak-sir-secure-flash")
            .unwrap();
        assert_eq!(tubitak.candidate_identifiers.len(), 9);
        assert!(tubitak.hardware_ids.is_empty());
        assert!(tubitak.candidate_identifiers.iter().all(|c| !c.promoted));
        for blocked_term in ["GISA", "POLA", "Gen Disk"] {
            assert!(
                !tubitak
                    .hardware_ids
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(blocked_term))
            );
        }
        let aselsan = dd_gap_plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "aselsan")
            .unwrap();
        assert!(aselsan.hardware_ids.is_empty());
        assert_eq!(aselsan.identity_coverage, IdentityCoverage::Unknown);
    }

    #[test]
    fn brand_matching_and_plan_matrix_all_20_scenarios() {
        use rustward_core::evaluate::{DecisionReason, Verdict, evaluate_device};

        let cat = sample_catalog();
        let make_policy =
            |mode: PolicyEnforcementMode, allowed: &[&str], denied: &[&str]| -> ValidatedPolicy {
                let raw = WorkstationPolicy {
                    schema_version: 1,
                    workstation_id: "PC-MATRIX".into(),
                    policy_version: 100,
                    mode: PolicyMode::DryRun,
                    enforcement_mode: mode,
                    catalog_version: cat.catalog().catalog_version.clone(),
                    allowed_brands: allowed
                        .iter()
                        .map(|id| BrandRule {
                            brand_id: (*id).to_string(),
                            enabled: true,
                            note: None,
                        })
                        .collect(),
                    denied_brands: denied
                        .iter()
                        .map(|id| BrandRule {
                            brand_id: (*id).to_string(),
                            enabled: true,
                            note: None,
                        })
                        .collect(),
                    denied_devices: vec![],
                    allowed_devices: vec![],
                };
                ValidatedPolicy::validate(raw, &cat).unwrap()
            };

        let mk_usb_parent = |inst: &str, vid: &str, pid: &str, svc: &str| DeviceRecord {
            instance_id: inst.into(),
            class_guid: Some("{36fc9e60-c465-11cf-8056-444553540000}".into()),
            class_name: Some("USB".into()),
            enumerator: Some("USB".into()),
            service: Some(svc.into()),
            hardware_ids: vec![format!("USB\\VID_{vid}&PID_{pid}")],
            present: Some(true),
            ..DeviceRecord::default()
        };
        let mk_storage_node = |inst: &str,
                               parent: Option<&str>,
                               hwids: Vec<&str>,
                               compat: Vec<&str>,
                               enumerator: &str,
                               class_guid: &str,
                               friendly: Option<&str>,
                               present: bool| DeviceRecord {
            instance_id: inst.into(),
            parent_instance_id: parent.map(str::to_string),
            hardware_ids: hwids.into_iter().map(str::to_string).collect(),
            compatible_ids: compat.into_iter().map(str::to_string).collect(),
            class_guid: Some(class_guid.into()),
            enumerator: Some(enumerator.into()),
            friendly_name: friendly.map(str::to_string),
            description: friendly.map(str::to_string),
            bus_reported_description: friendly.map(str::to_string),
            present: Some(present),
            ..DeviceRecord::default()
        };
        let eval_one = |pol: &ValidatedPolicy, snap_devs: &[DeviceRecord], target_inst: &str| {
            let snap = DeviceSnapshot {
                schema_version: 1,
                source: SnapshotSource::Synthetic {
                    description: "matrix".into(),
                },
                devices: snap_devs.to_vec(),
            };
            let idx = snap.index();
            let dev = idx.get(target_inst).unwrap();
            let cls = rustward_core::classify::classify(&idx, dev);
            evaluate_device(cls, dev, pol, &cat)
        };

        // Baseline non-storage & internal devices (Scenarios 14, 15, 16)
        let nvme_samsung = DeviceRecord {
            instance_id: "SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_SSD_980\\4&1&0&000000".into(),
            parent_instance_id: Some("PCI\\VEN_144D&DEV_A80A\\0000".into()),
            hardware_ids: vec![
                "SCSI\\DiskNVMe____Samsung_SSD_980_".into(),
                "GenDisk".into(),
            ],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("SCSI".into()),
            bus_type: Some("NVMe".into()),
            friendly_name: Some("Samsung SSD 980 PRO NVMe".into()),
            is_system_disk: Some(true),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let hid_kbd = mk_storage_node(
            "HID\\VID_046D&PID_C52B\\7&10",
            Some("USB\\VID_046D&PID_C52B\\1"),
            vec!["HID\\VID_046D&PID_C52B"],
            vec![],
            "HID",
            "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}",
            Some("USB Keyboard"),
            true,
        );
        let usb_printer = mk_storage_node(
            "USBPRINT\\HP_LASERJET\\7&20",
            Some("USB\\VID_03F0&PID_0123\\PRN1"),
            vec!["USBPRINT\\HPLaserJet_P1102"],
            vec![],
            "USBPRINT",
            "{4658ee7e-f050-11d1-b6bd-00c04fa372a7}",
            Some("HP LaserJet P1102"),
            true,
        );

        // Scenarios 1, 2, 3, 4, 10: Allowed verified + Partial (Samsung/Toshiba) + Multi-model + Single-HWID + UASP/USBSTOR
        let p_kingston = mk_usb_parent("USB\\VID_0951&PID_1666\\K1", "0951", "1666", "USBSTOR");
        let kingston_single_hwid = mk_storage_node(
            "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_1.00\\K1&0",
            Some("USB\\VID_0951&PID_1666\\K1"),
            // Single full model HWID without short vendor-level element:
            vec!["USBSTOR\\DiskKingstonDataTraveler_3.01.00"],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("Kingston DataTraveler 3.0"),
            true,
        );
        let p_sandisk = mk_usb_parent("USB\\VID_0781&PID_55A3\\S1", "0781", "55A3", "UASPStor");
        let sandisk_uasp = mk_storage_node(
            "SCSI\\DISK&VEN__USB&PROD__SANDISK_3.2GEN1\\7&1&0&000000",
            Some("USB\\VID_0781&PID_55A3\\S1"),
            vec![
                "SCSI\\Disk_____USB_SanDisk_3.2Gen11.00",
                "SCSI\\Disk_____USB_SanDisk_3.2Gen1",
            ],
            vec!["SCSI\\Disk"],
            "SCSI",
            DISK_DRIVE_CLASS_GUID,
            Some("SanDisk 3.2Gen1 USB Device"),
            true,
        );
        let p_sandisk2 = mk_usb_parent("USB\\VID_0781&PID_5581\\S2", "0781", "5581", "USBSTOR");
        let sandisk_usbstor = mk_storage_node(
            "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA_FLAIR_____&REV_1.00\\S2&0",
            Some("USB\\VID_0781&PID_5581\\S2"),
            vec![
                "USBSTOR\\DiskSanDisk_Ultra_Flair_____1.00",
                "USBSTOR\\DiskSanDisk_",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("SanDisk Ultra Flair"),
            true,
        );
        // Partial/VendorDocumented catalog brand (Samsung)
        let p_samsung = mk_usb_parent("USB\\VID_04E8&PID_1000\\SM1", "04E8", "1000", "USBSTOR");
        let samsung_flash = mk_storage_node(
            "USBSTOR\\DISK&VEN_SAMSUNG&PROD_FLASH_DRIVE_FIT&REV_1.00\\SM1&0",
            Some("USB\\VID_04E8&PID_1000\\SM1"),
            vec![
                "USBSTOR\\DiskSamsung_Flash_Drive_FIT_1.00",
                "USBSTOR\\DiskSamsung_",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("Samsung Flash Drive FIT"),
            true,
        );
        // Scenario 12: SanDisk U3 CdRom LUN + Disk LUN (Multi-LUN)
        let sandisk_u3_cdrom = mk_storage_node(
            "USBSTOR\\CDROM&VEN_SANDISK&PROD_CRUZER_U3&REV_1.00\\S2&1",
            Some("USB\\VID_0781&PID_5581\\S2"),
            vec![
                "USBSTOR\\CdRomSanDisk_Cruzer_U3_______1.00",
                "USBSTOR\\CdRomSanDisk_",
            ],
            vec!["USBSTOR\\CdRom"],
            "USBSTOR",
            "{4d36e965-e325-11ce-bfc1-08002be10318}",
            Some("SanDisk U3 CD-ROM"),
            true,
        );
        // Scenario 8: Conflicting VID (Kingston 0951 parent claiming SanDisk INQUIRY)
        let p_conflict = mk_usb_parent("USB\\VID_0951&PID_9999\\CF1", "0951", "9999", "USBSTOR");
        let conflict_dev = mk_storage_node(
            "USBSTOR\\DISK&VEN_SANDISK&PROD_SPOOFED_KEY&REV_1.00\\CF1&0",
            Some("USB\\VID_0951&PID_9999\\CF1"),
            vec![
                "USBSTOR\\DiskSanDisk_Spoofed_Key_____1.00",
                "USBSTOR\\DiskSanDisk_",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("SanDisk Ultra"),
            true,
        );
        // Scenario 9: Friendly-name spoofing ("SanDisk Ultra" / "PNY USB") with unknown VEN_EVIL
        let p_spoof = mk_usb_parent("USB\\VID_DEAD&PID_BEEF\\SPF", "DEAD", "BEEF", "USBSTOR");
        let spoof_dev = mk_storage_node(
            "USBSTOR\\DISK&VEN_EVILCORP&PROD_SPOOF&REV_1.00\\SPF&0",
            Some("USB\\VID_DEAD&PID_BEEF\\SPF"),
            vec![
                "USBSTOR\\DiskEvilCorpSpoof___________1.00",
                "USBSTOR\\DiskEvilCorp",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("SanDisk Ultra PNY Samsung"),
            true,
        );
        // Scenario 6 & 7: Unknown vendor & Generic USB vendor
        let p_generic = mk_usb_parent("USB\\VID_1234&PID_0001\\G1", "1234", "0001", "USBSTOR");
        let generic_dev = mk_storage_node(
            "USBSTOR\\DISK&VEN_GENERIC&PROD_FLASH_DISK&REV_1.00\\G1&0",
            Some("USB\\VID_1234&PID_0001\\G1"),
            vec![
                "USBSTOR\\DiskGeneric_Flash_Disk______1.00",
                "USBSTOR\\DiskGeneric_",
            ],
            vec!["USBSTOR\\Disk", "USBSTOR\\GenDisk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("Generic Flash Disk"),
            true,
        );
        // Scenario 13: Broken parent chain (SCSI Disk with no parent)
        let broken_scsi = mk_storage_node(
            "SCSI\\DISK&VEN_SANDISK&PROD_ORPHAN\\9&1&0&000000",
            None,
            vec![
                "SCSI\\DiskSanDisk_Orphan___________1.00",
                "SCSI\\DiskSanDisk_",
            ],
            vec!["SCSI\\Disk"],
            "SCSI",
            DISK_DRIVE_CLASS_GUID,
            Some("SanDisk Orphan"),
            true,
        );
        // Scenario 17: Non-present historical rejected Toshiba drive
        let non_present_toshiba = mk_storage_node(
            "USBSTOR\\DISK&VEN_TOSHIBA&PROD_TRANSMEMORY&REV_1.00\\OFFLINE1&0",
            Some("USB\\VID_0930&PID_6544\\OFFLINE1"),
            vec![
                "USBSTOR\\DiskToshiba_TransMemory_____1.00",
                "USBSTOR\\DiskToshiba_",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("Toshiba TransMemory"),
            false,
        );

        let inv = vec![
            nvme_samsung.clone(),
            hid_kbd.clone(),
            usb_printer.clone(),
            p_kingston,
            kingston_single_hwid.clone(),
            p_sandisk,
            sandisk_uasp.clone(),
            p_sandisk2,
            sandisk_usbstor.clone(),
            p_samsung,
            samsung_flash.clone(),
            sandisk_u3_cdrom.clone(),
            p_conflict,
            conflict_dev.clone(),
            p_spoof,
            spoof_dev.clone(),
            p_generic,
            generic_dev.clone(),
            broken_scsi.clone(),
            non_present_toshiba.clone(),
        ];

        // Matrix A: DefaultDeny allowing Samsung (Partial!), SanDisk (Verified), Kingston (single HWID), PNY (3-char offline)
        let pol_dd = make_policy(
            PolicyEnforcementMode::DefaultDeny,
            &["samsung", "sandisk", "kingston", "pny"],
            &["toshiba"],
        );
        let plan_dd = compile_compound_policy_with_capture(&pol_dd, &cat, &inv, None, true, true);

        // 1. Samsung (Partial) MUST emit AllowDeviceIDs even without Verified coverage!
        assert!(
            plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"USBSTOR\\DISKSAMSUNG_".to_string())
        );
        assert!(
            plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"SCSI\\DISKSAMSUNG_".to_string())
        );
        // 2. SanDisk UASP + USBSTOR emitted accurately; NEVER bogus guessed SanDisk prefixes!
        assert!(
            plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN1".to_string())
        );
        assert!(
            plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"USBSTOR\\DISKSANDISK_".to_string())
        );
        assert!(
            !plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"SCSI\\DISK_____USB_SANDISK_".to_string())
        );
        assert!(
            !plan_dd
                .compiled
                .allow_hardware_ids
                .contains(&"SCSI\\_____USB_SANDISK_".to_string())
        );
        // 3. Kingston single-HWID snapshot resolved & matched cleanly
        assert_eq!(
            eval_one(&pol_dd, &inv, &kingston_single_hwid.instance_id).verdict,
            Verdict::Allow
        );
        assert!(
            !plan_dd
                .compiled
                .deny_instance_ids
                .contains(&kingston_single_hwid.instance_id.to_ascii_uppercase())
        );
        // 4. Samsung flash & Multi-model SanDisk allowed; SanDisk U3 CdRom NOT allowed via disk brand
        assert_eq!(
            eval_one(&pol_dd, &inv, &samsung_flash.instance_id).verdict,
            Verdict::Allow
        );
        assert_eq!(
            eval_one(&pol_dd, &inv, &sandisk_uasp.instance_id).verdict,
            Verdict::Allow
        );
        assert_eq!(
            eval_one(&pol_dd, &inv, &sandisk_usbstor.instance_id).verdict,
            Verdict::Allow
        );
        assert_eq!(
            eval_one(&pol_dd, &inv, &sandisk_u3_cdrom.instance_id).verdict,
            Verdict::Deny
        );
        assert!(
            plan_dd
                .compiled
                .deny_instance_ids
                .contains(&sandisk_u3_cdrom.instance_id.to_ascii_uppercase())
        );
        // 5. Conflicting VID+INQUIRY failed closed at Layer 1 WITHOUT poisoning real SanDisk HWIDs!
        let cf_eval = eval_one(&pol_dd, &inv, &conflict_dev.instance_id);
        assert_eq!(cf_eval.verdict, Verdict::Deny);
        assert!(matches!(
            cf_eval.reason,
            DecisionReason::ConflictingIdentifiers { .. }
        ));
        assert!(
            plan_dd
                .compiled
                .deny_instance_ids
                .contains(&conflict_dev.instance_id.to_ascii_uppercase())
        );
        assert!(
            !plan_dd
                .compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKSANDISK_".to_string())
        );
        // 6. Spoofed friendly_name / 3-char slug PNY NEVER matches & is denied cleanly
        assert_eq!(
            eval_one(&pol_dd, &inv, &spoof_dev.instance_id).verdict,
            Verdict::Deny
        );
        assert!(
            plan_dd
                .compiled
                .deny_instance_ids
                .contains(&spoof_dev.instance_id.to_ascii_uppercase())
        );
        let pny_view = plan_dd
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "pny")
            .unwrap();
        assert_eq!(pny_view.connected_count, 0);
        // 7. Generic USB & Offline/Non-present rejected Toshiba denied without generic HWIDs in allow/deny
        assert_eq!(
            eval_one(&pol_dd, &inv, &generic_dev.instance_id).verdict,
            Verdict::Deny
        );
        assert!(
            plan_dd
                .compiled
                .deny_instance_ids
                .contains(&generic_dev.instance_id.to_ascii_uppercase())
        );
        assert!(
            plan_dd
                .compiled
                .deny_instance_ids
                .contains(&non_present_toshiba.instance_id.to_ascii_uppercase())
        );
        assert!(
            !plan_dd
                .compiled
                .deny_hardware_ids
                .iter()
                .chain(plan_dd.compiled.allow_hardware_ids.iter())
                .any(|id| is_generic_storage_id(id))
        );
        // 8. Internal Samsung NVMe, HID keyboard, USB printer & broken parent SCSI never blocked or misclassified
        assert!(
            plan_dd
                .compiled
                .allow_instance_ids
                .contains(&nvme_samsung.instance_id.to_ascii_uppercase())
        );
        assert!(
            !plan_dd
                .compiled
                .deny_instance_ids
                .contains(&nvme_samsung.instance_id.to_ascii_uppercase())
        );
        assert!(
            !plan_dd
                .compiled
                .deny_instance_ids
                .iter()
                .chain(plan_dd.compiled.allow_instance_ids.iter())
                .any(|id| id.contains("046D") || id.contains("USBPRINT"))
        );
        assert!(
            !plan_dd
                .compiled
                .deny_instance_ids
                .iter()
                .any(|id| id.contains("ORPHAN"))
        );
        assert!(
            !plan_dd
                .compiled
                .allow_hardware_ids
                .iter()
                .any(|id| id.contains("ORPHAN"))
        );

        // Matrix B: VendorC unconfigured -> GenericVendorIdentity; VendorC allowed -> BrandAllowed + AllowDeviceIDs
        let p_vc = mk_usb_parent("USB\\VID_346D&PID_5678\\VC1", "346D", "5678", "USBSTOR");
        let dev_vc = mk_storage_node(
            "USBSTOR\\DISK&VEN_VENDORC&PROD_PRODUCTCODE&REV_3.20\\VC1&0",
            Some("USB\\VID_346D&PID_5678\\VC1"),
            vec![
                "USBSTOR\\DiskVendorC_ProductCode_____3.20",
                "USBSTOR\\DiskVendorC_",
            ],
            vec!["USBSTOR\\Disk"],
            "USBSTOR",
            DISK_DRIVE_CLASS_GUID,
            Some("VendorCo ProductCode"),
            true,
        );
        let inv_vc = vec![p_vc, dev_vc.clone()];
        let pol_vc_unconf = make_policy(PolicyEnforcementMode::DefaultDeny, &["sandisk"], &[]);
        assert_eq!(
            eval_one(&pol_vc_unconf, &inv_vc, &dev_vc.instance_id).verdict,
            Verdict::Deny
        );
        let pol_vc_allow = make_policy(PolicyEnforcementMode::DefaultDeny, &["vendorc"], &[]);
        assert_eq!(
            eval_one(&pol_vc_allow, &inv_vc, &dev_vc.instance_id).verdict,
            Verdict::Allow
        );
        let plan_vc =
            compile_compound_policy_with_capture(&pol_vc_allow, &cat, &inv_vc, None, true, true);
        assert!(
            plan_vc
                .compiled
                .allow_hardware_ids
                .contains(&"USBSTOR\\DISKVENDORC_".to_string())
        );
        assert!(
            !plan_vc
                .compiled
                .deny_instance_ids
                .contains(&dev_vc.instance_id.to_ascii_uppercase())
        );
    }

    #[test]
    fn all_54_catalog_brands_bulk_allow_and_deny_matrix() {
        let cat = sample_catalog();
        assert_eq!(cat.catalog().brands.len(), 54);

        let all_ids: Vec<String> = cat.catalog().brands.iter().map(|b| b.id.clone()).collect();
        let build_policy =
            |mode: PolicyEnforcementMode, allowed: Vec<String>, denied: Vec<String>| {
                ValidatedPolicy::validate(
                    WorkstationPolicy {
                        schema_version: 1,
                        workstation_id: "PC-54".into(),
                        policy_version: 1,
                        mode: PolicyMode::DryRun,
                        enforcement_mode: mode,
                        catalog_version: cat.catalog().catalog_version.clone(),
                        allowed_brands: allowed
                            .into_iter()
                            .map(|brand_id| BrandRule {
                                brand_id,
                                enabled: true,
                                note: None,
                            })
                            .collect(),
                        denied_brands: denied
                            .into_iter()
                            .map(|brand_id| BrandRule {
                                brand_id,
                                enabled: true,
                                note: None,
                            })
                            .collect(),
                        denied_devices: vec![],
                        allowed_devices: vec![],
                    },
                    &cat,
                )
                .unwrap()
            };

        // 1. DefaultDeny with all 54 brands selected as Allowed:
        //    - 51 brands with catalog identifiers produce AllowDeviceIDs without generics/wildcards.
        //    - 3 empty brands (tubitak, tubitak-sir-secure-flash, aselsan) emit 0 AllowDeviceIDs.
        let plan_all_allowed = compile_compound_policy_with_capture(
            &build_policy(PolicyEnforcementMode::DefaultDeny, all_ids.clone(), vec![]),
            &cat,
            &[],
            None,
            true,
            true,
        );
        assert!(!plan_all_allowed.compiled.allow_hardware_ids.is_empty());
        assert!(plan_all_allowed.compiled.deny_hardware_ids.is_empty());
        let empty_brands: Vec<&str> = plan_all_allowed
            .manufacturers
            .iter()
            .filter(|m| m.hardware_ids.is_empty())
            .map(|m| m.brand_id.as_str())
            .collect();
        assert_eq!(
            empty_brands,
            vec!["tubitak", "tubitak-sir-secure-flash", "aselsan"]
        );
        for id in &plan_all_allowed.compiled.allow_hardware_ids {
            assert!(!is_generic_storage_id(id), "generic ID leaked: {id}");
            assert!(
                !id.contains('*') && !id.contains('?'),
                "wildcard leaked: {id}"
            );
        }

        // 2. DefaultAllow with all 54 brands explicitly denied:
        let plan_all_denied = compile_compound_policy_with_capture(
            &build_policy(PolicyEnforcementMode::DefaultAllow, vec![], all_ids),
            &cat,
            &[],
            None,
            true,
            true,
        );
        assert!(plan_all_denied.compiled.allow_hardware_ids.is_empty());
        assert_eq!(
            plan_all_denied.compiled.deny_hardware_ids,
            plan_all_allowed.compiled.allow_hardware_ids
        );

        // 3. DefaultDeny with NO allowed brands (`Disabled` Layer 2 coverage across all 51 brands):
        let plan_default_deny_none = compile_compound_policy_with_capture(
            &build_policy(PolicyEnforcementMode::DefaultDeny, vec![], vec![]),
            &cat,
            &[],
            None,
            true,
            true,
        );
        assert!(
            plan_default_deny_none
                .compiled
                .allow_hardware_ids
                .is_empty()
        );
        assert_eq!(
            plan_default_deny_none.compiled.deny_hardware_ids,
            plan_all_allowed.compiled.allow_hardware_ids
        );
    }

    #[test]
    fn tubitak_sir_nine_verbatim_candidates_never_promoted_under_adversarial_devices() {
        let cat = sample_catalog();
        let expected_candidates = [
            "USBSTOR\\Disk TUBITAK SIR_Secure_Flash0100",
            "USBSTOR\\Disk TUBITAK SIR Secure_Flash",
            "USBSTOR\\Disk TUBITAK",
            "USBSTOR\\TUBITAK_SIR_Secure_Flash0",
            "TUBITAK_SIR_Secure_Flash0",
            "USBSTOR\\Gen Disk",
            "GISA",
            "POLA",
            "Gen Disk",
        ];
        let pol = ValidatedPolicy::validate(
            WorkstationPolicy {
                schema_version: 1,
                workstation_id: "PC-SIR".into(),
                policy_version: 1,
                mode: PolicyMode::DryRun,
                enforcement_mode: PolicyEnforcementMode::DefaultDeny,
                catalog_version: cat.catalog().catalog_version.clone(),
                allowed_brands: vec![
                    BrandRule {
                        brand_id: "tubitak-sir-secure-flash".into(),
                        enabled: true,
                        note: None,
                    },
                    BrandRule {
                        brand_id: "tubitak".into(),
                        enabled: true,
                        note: None,
                    },
                    BrandRule {
                        brand_id: "aselsan".into(),
                        enabled: true,
                        note: None,
                    },
                ],
                denied_brands: vec![],
                denied_devices: vec![],
                allowed_devices: vec![],
            },
            &cat,
        )
        .unwrap();

        let adversarial_gisa = DeviceRecord {
            instance_id: "USBSTOR\\DISK&VEN_UNKNOWN&PROD_GISA\\ADV1".into(),
            hardware_ids: vec!["USBSTOR\\Gen Disk".into(), "Gen Disk".into(), "GISA".into()],
            class_guid: Some(DISK_DRIVE_CLASS_GUID.into()),
            enumerator: Some("USBSTOR".into()),
            friendly_name: Some("TÜBİTAK SIR GISA POLA Gen Disk".into()),
            parent_instance_id: Some("USB\\VID_DEAD&PID_0001\\ADV1".into()),
            present: Some(true),
            ..DeviceRecord::default()
        };
        let plan = compile_compound_policy_with_capture(
            &pol,
            &cat,
            std::slice::from_ref(&adversarial_gisa),
            None,
            true,
            true,
        );
        assert!(plan.compiled.allow_hardware_ids.is_empty());
        assert!(
            plan.compiled
                .deny_instance_ids
                .contains(&adversarial_gisa.instance_id.to_ascii_uppercase())
        );

        let sir = plan
            .manufacturers
            .iter()
            .find(|m| m.brand_id == "tubitak-sir-secure-flash")
            .unwrap();
        let actual: Vec<&str> = sir
            .candidate_identifiers
            .iter()
            .map(|c| c.value.as_str())
            .collect();
        assert_eq!(actual, expected_candidates);
        assert!(sir.hardware_ids.is_empty());
        assert_eq!(sir.connected_count, 0);
        assert!(sir.candidate_identifiers.iter().all(|c| !c.promoted));
    }
}
