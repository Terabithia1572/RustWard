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
use rustward_core::id_intel::{
    IdentifierCategory, is_enforceable_hardware_id, is_generic_storage_identifier,
};
use rustward_core::ids::{StorageIdNamespace, parse_inquiry_identity, vendor_level_hardware_id};
use rustward_core::policy::{PolicyEnforcementMode, ValidatedPolicy};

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
    if s.contains('*') || s.contains('?') || s.contains('/') || s.contains("..") || s.contains('\0') {
        return Err("wildcards, slashes, or directory traversal sequences are not allowed");
    }
    let upper = s.to_ascii_uppercase();
    if is_generic_storage_id(s) {
        return Err("generic storage and compatible identifiers cannot be targeted as manufacturer identities");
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
        return Err("input devices (keyboard, mouse) are strictly protected and cannot be targeted");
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
    /// Whether the compound policy is currently verified as applied.
    pub is_applied: bool,
}

fn collect_list_if_enabled(snapshot: &PolicySnapshot, list_name: &str, uppercase: bool) -> (bool, BTreeSet<String>) {
    let mut set = BTreeSet::new();
    let enabled = snapshot.dword(list_name) == Some(1);
    let sub = format!(
        r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions\{list_name}"
    );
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
    hasher.update(if layered { b"layered:1\n" } else { b"layered:0\n" });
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
    hasher.update(if retroactive { b"retro:1\n" } else { b"retro:0\n" });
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
            a_enum == "USB" || a_enum == "USBSTOR" || a.instance_id.to_ascii_uppercase().starts_with("USB\\")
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

fn dev_matches_brand_text(dev: &DeviceRecord, brand: &BrandEntry) -> bool {
    let mut terms: Vec<String> = vec![brand.id.to_ascii_lowercase(), brand.display_name.to_ascii_lowercase()];
    terms.extend(brand.aliases.iter().map(|a| a.to_ascii_lowercase()));
    let haystack = [
        dev.friendly_name.as_deref().unwrap_or_default(),
        dev.description.as_deref().unwrap_or_default(),
        dev.bus_reported_description.as_deref().unwrap_or_default(),
    ]
    .join(" ")
    .to_ascii_lowercase();
    terms.iter().any(|t| t.len() >= 3 && haystack.contains(t))
        || dev.hardware_ids.iter().any(|h| {
            let hl = h.to_ascii_lowercase();
            terms.iter().any(|t| t.len() >= 3 && hl.contains(t))
        })
}

fn dev_matches_brand(dev: &DeviceRecord, brand: &BrandEntry, resolved_ids: &[String]) -> bool {
    if resolved_ids.iter().any(|id| dev.has_id(id)) {
        return true;
    }
    if let Some(inquiry) = parse_inquiry_identity(&dev.hardware_ids) {
        let vendor = inquiry.vendor_display();
        if vendor.eq_ignore_ascii_case(&brand.display_name)
            || brand.identifiers.iter().any(|i| {
                i.kind == IdentifierKind::InquiryVendor && i.value.eq_ignore_ascii_case(&vendor)
            })
        {
            return true;
        }
        if let Some(prod) = inquiry.product_display() {
            let pu = prod.to_ascii_uppercase();
            if pu.contains(&brand.display_name.to_ascii_uppercase())
                || pu.contains(&brand.id.to_ascii_uppercase())
            {
                return true;
            }
        }
    }
    for ident in &brand.identifiers {
        if ident.kind == IdentifierKind::UsbVid {
            let vid = format!("VID_{}", ident.value.to_ascii_uppercase());
            if dev.has_id(&vid)
                || dev.hardware_ids.iter().any(|h| h.to_ascii_uppercase().contains(&vid))
                || dev.parent_instance_id.as_deref().is_some_and(|p| p.to_ascii_uppercase().contains(&vid))
            {
                return true;
            }
        }
        if ident.kind == IdentifierKind::HardwareId && dev.has_id(&ident.value) {
            return true;
        }
    }
    dev_matches_brand_text(dev, brand)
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
                if brand.id.eq_ignore_ascii_case("sandisk") {
                    for uasp_id in [
                        "SCSI\\Disk_____USB_SanDisk_",
                        "SCSI\\_____USB_SanDisk_",
                    ] {
                        if validate_hardware_id(uasp_id).is_ok() && !is_generic_storage_id(uasp_id)
                        {
                            ids.insert(uasp_id.to_ascii_uppercase());
                        }
                    }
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
                && (dev.hardware_ids.iter().any(|h| h.eq_ignore_ascii_case(&cand.value))
                    || dev.compatible_ids.iter().any(|c| c.eq_ignore_ascii_case(&cand.value))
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

    // 3. Correlate connected USB storage devices (internal/system disks strictly ignored).
    // Empty-catalog profiles (`brand.identifiers.is_empty()` and no promoted candidates)
    // expose live hardware IDs for diagnostic review WITHOUT auto-promoting unverified rules!
    let mut live_hwids = BTreeSet::new();
    let mut connected_count = 0usize;
    let initial_ids: Vec<String> = ids.iter().cloned().collect();
    let catalog_has_verified_anchor = !brand.identifiers.is_empty() || !initial_ids.is_empty();

    for dev in inventory {
        if !is_manageable_usb_storage_node(dev, index) {
            continue;
        }
        if !dev_matches_brand(dev, brand, &initial_ids) {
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
            if catalog_has_verified_anchor {
                let upper = trimmed.to_ascii_uppercase();
                if validate_hardware_id(&upper).is_ok() && !is_generic_storage_id(&upper) {
                    ids.insert(upper);
                    has_lab_verified = true;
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
    let empty_snap = PolicySnapshot::default();
    let snap = snapshot.unwrap_or(&empty_snap);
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
        let resolved = resolve_brand_hardware_ids(brand, inventory, &index);
        let ids = resolved.ids;
        let coverage = resolved.coverage;
        let notes = resolved.notes;

        let configured_intention = if let Some(rule) =
            inner_policy.denied_brands.iter().find(|r| r.brand_id == brand.id)
        {
            if rule.enabled {
                ConfiguredIntention::ExplicitDeny
            } else {
                ConfiguredIntention::Disabled
            }
        } else if let Some(rule) =
            inner_policy.allowed_brands.iter().find(|r| r.brand_id == brand.id)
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
        } else if configured_intention == ConfiguredIntention::Allowed
            && coverage == IdentityCoverage::Verified
        {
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
                } else if ids.iter().all(|id| observed.active_denies.contains(id)) {
                    WindowsPolicyStatus::Applied
                } else {
                    WindowsPolicyStatus::NotApplied
                }
            }
            ConfiguredIntention::Allowed => {
                if ids.is_empty() {
                    WindowsPolicyStatus::NotApplied
                } else if ids.iter().all(|id| observed.active_allows.contains(id)) {
                    WindowsPolicyStatus::Applied
                } else {
                    WindowsPolicyStatus::NotApplied
                }
            }
            ConfiguredIntention::Disabled => {
                if enforcement_mode == PolicyEnforcementMode::DefaultDeny
                    && observed
                        .active_deny_classes
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(DISK_DRIVE_CLASS_GUID))
                    && observed.layered
                {
                    WindowsPolicyStatus::Applied
                } else {
                    WindowsPolicyStatus::NotApplied
                }
            }
        };

        let mut device_outcome = DeviceOutcomeStatus::NotConnected;
        for dev in inventory {
            if dev.present != Some(true) || !is_manageable_usb_storage_node(dev, &index) {
                continue;
            }
            if dev_matches_brand(dev, brand, &ids) {
                if dev.problem_code == Some(28) {
                    let expected_allowed = configured_intention == ConfiguredIntention::Allowed
                        && (enforcement_mode == PolicyEnforcementMode::DefaultAllow
                            || coverage == IdentityCoverage::Verified);
                    if expected_allowed {
                        let denied_in_windows = ids.iter().any(|id| observed.active_denies.contains(id))
                            || dev.hardware_ids.iter().any(|h| observed.active_denies.contains(&h.to_ascii_uppercase()));
                        device_outcome = if denied_in_windows {
                            DeviceOutcomeStatus::InstallationDenied
                        } else {
                            DeviceOutcomeStatus::DriverRecoveryNeeded
                        };
                    } else {
                        device_outcome = DeviceOutcomeStatus::InstallationDenied;
                    }
                    break;
                } else if dev.problem_code == Some(1) {
                    device_outcome = DeviceOutcomeStatus::Unknown;
                } else {
                    device_outcome = DeviceOutcomeStatus::Accessible;
                }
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
        if validate_hardware_id(&hw_upper).is_ok() && !is_generic_storage_id(&hw_upper) {
            planned_denies.insert(hw_upper.clone());
        }
        if let Some(inst) = d_rule.instance_id.as_deref() {
            let iu = inst.trim().to_ascii_uppercase();
            if !iu.is_empty() && !iu.contains('*') && !iu.contains('?') {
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
                deny_instance_ids.insert(dev.instance_id.trim().to_ascii_uppercase());
                for h in &dev.hardware_ids {
                    let h_upper = h.trim().to_ascii_uppercase();
                    if validate_hardware_id(&h_upper).is_ok() && !is_generic_storage_id(&h_upper) {
                        planned_denies.insert(h_upper);
                    }
                }
                if dev.present == Some(true) {
                    outcome = match dev.problem_code {
                        Some(28) => DeviceOutcomeStatus::InstallationDenied,
                        Some(1) => DeviceOutcomeStatus::Unknown,
                        _ => DeviceOutcomeStatus::Accessible,
                    };
                }
            }
        }

        let windows_status = if observed.active_denies.contains(&hw_upper)
            || d_rule
                .instance_id
                .as_deref()
                .is_some_and(|i| observed.active_deny_instances.contains(&i.to_ascii_uppercase()))
        {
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
        if validate_hardware_id(&hw_upper).is_ok() && !is_generic_storage_id(&hw_upper) {
            planned_allows.insert(hw_upper.clone());
        }

        let windows_status = if observed.active_allows.contains(&hw_upper) {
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
                outcome = match dev.problem_code {
                    Some(28) => DeviceOutcomeStatus::DriverRecoveryNeeded,
                    Some(1) => DeviceOutcomeStatus::Unknown,
                    _ => DeviceOutcomeStatus::Accessible,
                };
                break;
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
    if enforcement_mode == PolicyEnforcementMode::DefaultDeny {
        deny_device_classes.push(DISK_DRIVE_CLASS_GUID.to_string());

        for dev in inventory {
            if is_internal_disk_instance(dev, &index) {
                allow_instance_ids.insert(dev.instance_id.trim().to_ascii_uppercase());
                continue;
            }
            if !is_manageable_usb_storage_node(dev, &index) {
                continue;
            }
            let dev_upper = dev.instance_id.trim().to_ascii_uppercase();
            let explicitly_denied = deny_instance_ids.contains(&dev_upper)
                || dev
                    .hardware_ids
                    .iter()
                    .any(|h| planned_denies.contains(&h.trim().to_ascii_uppercase()));
            let permitted_by_verified_brand = manufacturer_views.iter().any(|m| {
                m.configured_intention == ConfiguredIntention::Allowed
                    && m.identity_coverage == IdentityCoverage::Verified
                    && !m.hardware_ids.is_empty()
                    && inner_catalog
                        .brands
                        .iter()
                        .find(|b| b.id == m.brand_id)
                        .is_some_and(|b| dev_matches_brand(dev, b, &m.hardware_ids))
            });
            let permitted_by_device_rule = inner_policy.allowed_devices.iter().any(|a| {
                a.enabled
                    && (a.instance_id.as_deref().is_some_and(|inst| dev.instance_id.eq_ignore_ascii_case(inst))
                        || dev.has_id(&a.hardware_id))
            });

            if explicitly_denied || (!permitted_by_verified_brand && !permitted_by_device_rule) {
                deny_instance_ids.insert(dev_upper);
                for h in &dev.hardware_ids {
                    let hu = h.trim().to_ascii_uppercase();
                    if validate_hardware_id(&hu).is_ok()
                        && !is_generic_storage_id(&hu)
                        && !planned_allows.contains(&hu)
                    {
                        planned_denies.insert(hu);
                    }
                }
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
                if !is_manageable_usb_storage_node(dev, &index)
                    || !dev_matches_brand(dev, brand, &m.hardware_ids)
                {
                    continue;
                }
                for dev_id in &dev.hardware_ids {
                    let dev_upper = dev_id.trim().to_ascii_uppercase();
                    if planned_denies.contains(&dev_upper) && !conflicting_ids.contains(&dev_upper) {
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
            let matches_active_deny = m.hardware_ids.iter().any(|id| {
                observed
                    .active_denies
                    .iter()
                    .any(|ad| ad == id || ad.starts_with(id) || id.starts_with(ad))
            });
            if matches_active_deny {
                m.windows_policy = WindowsPolicyStatus::Conflict;
            } else if m.hardware_ids.iter().all(|id| observed.active_allows.contains(id))
                && (enforcement_mode == PolicyEnforcementMode::DefaultAllow || observed.layered)
            {
                m.windows_policy = WindowsPolicyStatus::Applied;
            } else {
                m.windows_policy = WindowsPolicyStatus::NotApplied;
            }
        }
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
    hasher.update(if retroactive { b"retro:1\n" } else { b"retro:0\n" });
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

    let flag_drift = observed.deny_unspecified
        || observed.deny_device_classes_retroactive
        || (desired_has_any_rules && !observed.layered)
        || (!deny_list.is_empty() && observed.retroactive != retroactive);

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

    let has_stale_allows_from_denied = manufacturer_views.iter().any(|m| {
        m.windows_policy == WindowsPolicyStatus::Conflict
    });

    let status = if has_conflict || has_stale_allows_from_denied {
        AuthoritativePolicyStatus::PartialDrift
    } else if !desired_has_any_rules && !observed.raw_gpo_present {
        AuthoritativePolicyStatus::NotConfigured
    } else if !observed.raw_gpo_present && desired_has_any_rules {
        AuthoritativePolicyStatus::PendingChanges
    } else if !is_synchronized {
        AuthoritativePolicyStatus::PartialDrift
    } else {
        let any_driver_recovery_or_mismatch = manufacturer_views.iter().any(|m| {
            m.device_outcome == DeviceOutcomeStatus::DriverRecoveryNeeded
                || (m.configured_intention == ConfiguredIntention::ExplicitDeny
                    && m.device_outcome == DeviceOutcomeStatus::Accessible)
                || (m.configured_intention == ConfiguredIntention::Allowed
                    && m.device_outcome == DeviceOutcomeStatus::InstallationDenied)
        });
        if any_driver_recovery_or_mismatch {
            AuthoritativePolicyStatus::AppliedToWindows
        } else {
            AuthoritativePolicyStatus::VerifiedInWindows
        }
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

    let safety_checklist = match enforcement_mode {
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

    let can_apply = match enforcement_mode {
        PolicyEnforcementMode::DefaultDeny => !has_conflict,
        PolicyEnforcementMode::DefaultAllow => {
            (desired_has_any_rules || observed.raw_gpo_present) && !has_conflict
        }
    };

    let blocker_reason = if has_conflict {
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
        is_applied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(plan.safety_checklist.iter().any(|s| s.contains("NVMe Disk (C:)")));
        assert!(plan.safety_checklist.iter().any(|s| s.contains("Klavye, Fare")));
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

        assert!(!is_generic_storage_id("USBSTOR\\DiskKingstonDataTraveler_3.0____"));
        assert!(!is_generic_storage_id("USBSTOR\\DiskVendorC_ProductCode_____3.20"));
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
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json")).unwrap();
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
        let deny_sub = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\DENYDEVICEIDS";
        let mut snap = PolicySnapshot::default();
        snap.values.insert(
            ValueRef::new(restr_key, "DenyDeviceIDs"),
            RegData::Dword(1),
        );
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
            !plan.compiled.deny_hardware_ids.contains(&"USBSTOR\\GENDISK".to_string()),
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
            !plan.compiled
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
        applied_snap.values.insert(
            ValueRef::new(restr_key, "DenyDeviceIDs"),
            RegData::Dword(1),
        );
        for (i, deny_id) in plan.compiled.deny_hardware_ids.iter().enumerate() {
            applied_snap.values.insert(
                ValueRef::new(deny_sub, &(i + 1).to_string()),
                RegData::Sz(deny_id.clone()),
            );
        }
        let allow_sub = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\ALLOWDEVICEIDS";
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
        let deny_sub = "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS\\DEVICEINSTALL\\RESTRICTIONS\\DENYDEVICEIDS";
        let mut snap = PolicySnapshot::default();
        snap.values.insert(
            ValueRef::new(restr_key, "DenyDeviceIDs"),
            RegData::Dword(1),
        );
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
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json")).unwrap();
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
        assert_eq!(vendorc.device_outcome, DeviceOutcomeStatus::DriverRecoveryNeeded);
    }

    #[test]
    fn test_sandisk_uasp_hardware_ids_and_transitions() {
        let raw: ManufacturerCatalog =
            serde_json::from_str(include_str!("../../../config/manufacturer-catalog.json")).unwrap();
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
            service: Some("disk".into()),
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
            service: Some("disk".into()),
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

        // SanDisk denies must contain both UASP patterns and specific hardware IDs
        assert!(plan1.compiled.deny_hardware_ids.contains(&"SCSI\\DISK_____USB_SANDISK_".to_string()));
        assert!(plan1.compiled.deny_hardware_ids.contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN1".to_string()));
        assert!(plan1.compiled.deny_hardware_ids.contains(&"USBSTOR\\DISKSANDISK_".to_string()));
        // Kingston denies must also be present
        assert!(plan1.compiled.deny_hardware_ids.contains(&"USBSTOR\\DISKKINGSTON".to_string()));

        // Strictly NO generic storage IDs in deny list
        assert!(!plan1.compiled.deny_hardware_ids.contains(&"SCSI\\DISK_____USB".to_string()));
        assert!(!plan1.compiled.deny_hardware_ids.contains(&"SCSI\\DISK".to_string()));
        assert!(!plan1.compiled.deny_hardware_ids.contains(&"USBSTOR\\GENDISK".to_string()));

        let sandisk_view1 = plan1.manufacturers.iter().find(|m| m.brand_id == "sandisk").unwrap();
        assert_eq!(sandisk_view1.configured_intention, ConfiguredIntention::ExplicitDeny);
        assert_eq!(sandisk_view1.device_outcome, DeviceOutcomeStatus::InstallationDenied);

        // 2. Transition policy: SanDisk becomes Allowed, Kingston stays ExplicitDeny
        let p2 = WorkstationPolicy {
            schema_version: 1,
            workstation_id: "PC-01".into(),
            policy_version: 51,
            mode: PolicyMode::DryRun,
            enforcement_mode: PolicyEnforcementMode::DefaultAllow,
            catalog_version: cat.catalog().catalog_version.clone(),
            allowed_brands: vec![
                BrandRule {
                    brand_id: "sandisk".into(),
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
            ],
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
        assert!(!plan2.compiled.deny_hardware_ids.contains(&"SCSI\\DISK_____USB_SANDISK_".to_string()));
        assert!(!plan2.compiled.deny_hardware_ids.contains(&"SCSI\\DISK_____USB_SANDISK_3.2GEN1".to_string()));
        assert!(!plan2.compiled.deny_hardware_ids.contains(&"USBSTOR\\DISKSANDISK_".to_string()));

        // Kingston denies must be retained
        assert!(plan2.compiled.deny_hardware_ids.contains(&"USBSTOR\\DISKKINGSTON".to_string()));

        let sandisk_view2 = plan2.manufacturers.iter().find(|m| m.brand_id == "sandisk").unwrap();
        assert_eq!(sandisk_view2.configured_intention, ConfiguredIntention::Allowed);
        assert_eq!(sandisk_view2.device_outcome, DeviceOutcomeStatus::DriverRecoveryNeeded);

        let kingston_view2 = plan2.manufacturers.iter().find(|m| m.brand_id == "kingston").unwrap();
        assert_eq!(kingston_view2.configured_intention, ConfiguredIntention::ExplicitDeny);
        assert_eq!(kingston_view2.device_outcome, DeviceOutcomeStatus::InstallationDenied);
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
        assert_eq!(plan.compiled.deny_device_classes, vec![DISK_DRIVE_CLASS_GUID]);
        assert!(plan.compiled.allow_instance_ids.iter().any(|i| i.contains("VMWARE")));
        assert!(!plan.compiled.allow_instance_ids.iter().any(|i| i.contains("ACME") || i.contains("SANDISK")));
        assert!(plan.compiled.allow_hardware_ids.iter().any(|h| h.contains("SANDISK")));
        assert!(!plan.compiled.allow_hardware_ids.iter().any(|h| is_generic_storage_id(h)));
        assert!(plan.compiled.deny_instance_ids.iter().any(|i| i.contains("ACME")));
        assert!(plan.compiled.deny_hardware_ids.iter().any(|h| h.contains("KINGSTON")));
        assert!(plan.compiled.deny_hardware_ids.iter().any(|h| h.contains("ACME")));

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
        assert_eq!(synced.status, AuthoritativePolicyStatus::VerifiedInWindows);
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
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "USBSTOR\\Disk TUBITAK SIR_Secure_Flash0100"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "USBSTOR\\Disk TUBITAK SIR Secure_Flash"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "USBSTOR\\Disk TUBITAK"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "USBSTOR\\TUBITAK_SIR_Secure_Flash0"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "TUBITAK_SIR_Secure_Flash0"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "USBSTOR\\Gen Disk"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "gisa"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "pola"));
        assert!(sir.candidate_identifiers.iter().any(|c| c.value == "Gen Disk"));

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
}
