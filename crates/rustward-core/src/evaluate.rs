//! Default-deny policy evaluation with evidence.
//!
//! The decision rule mirrors what the candidate Windows mechanism can
//! enforce (an exact match on the vendor-level INQUIRY hardware ID), while
//! failing closed when a device's USB VID belongs to a *different* catalog
//! manufacturer than its self-reported INQUIRY vendor (e.g. a Kingston VID
//! claiming `SanDisk` in SCSI INQUIRY). Unlisted bridge VIDs and friendly
//! names never authorize on their own and are recorded as evidence.

use serde::{Deserialize, Serialize};

use crate::catalog::ValidatedCatalog;
use crate::classify::{Classification, DeviceCategory, StorageScope, classify};
use crate::device::{DeviceRecord, DeviceSnapshot};
use crate::ids::{InquiryIdentity, extract_inquiry_vendor_fallback, parse_usb_vid_pid};
use crate::policy::{PolicyMode, ValidatedPolicy};

/// Shared, fail-closed technical brand identity resolution for a storage device.
/// Never matches friendly names, descriptions, or uncorroborated bare USB VIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TechnicalBrandResolution<'a> {
    /// Matched to a known catalog brand via non-conflicting INQUIRY, corroborated
    /// UASP product+VID, or exact catalog hardware ID.
    Matched {
        /// Catalog brand identifier.
        brand_id: &'a str,
        /// Recoverable INQUIRY identity used during matching, if any.
        inquiry: Option<InquiryIdentity>,
        /// USB VID:xxxx string if known.
        usb_vid_hex: Option<String>,
        /// Resolved via UASP product+VID or exact catalog `HardwareId`.
        via_uasp_or_hwid: bool,
        /// Whether a conflicting catalog USB VID was detected.
        conflicting_vid_brands: Option<Vec<String>>,
    },
    /// Generic INQUIRY vendor (for example `USB`, `Generic`, `VendorC`) that did
    /// not match an allowed/configured hardware profile.
    GenericVendor {
        /// Human-readable INQUIRY vendor string.
        vendor: String,
        /// Recovered INQUIRY identity.
        inquiry: InquiryIdentity,
    },
    /// Non-generic INQUIRY vendor not present in the catalog.
    UnknownVendor {
        /// Human-readable INQUIRY vendor string.
        vendor: String,
        /// Recovered INQUIRY identity.
        inquiry: InquiryIdentity,
    },
    /// No enforceable `USBSTOR\` / `SCSI\` / catalog `HardwareId` identity found.
    MissingIdentity,
}

fn effective_usb_vid(device: &DeviceRecord, classification: &Classification) -> Option<u16> {
    classification
        .usb_ancestor
        .as_ref()
        .map(|u| u.ids.vid)
        .or_else(|| {
            device
                .parent_instance_id
                .as_deref()
                .and_then(parse_usb_vid_pid)
                .map(|u| u.vid)
        })
}

/// Resolve a device's technical manufacturer brand using the shared fail-closed rules
/// enforced by both `evaluate_device` and Windows policy compilation.
#[must_use]
pub fn resolve_technical_device_brand<'a>(
    device: &DeviceRecord,
    classification: &Classification,
    policy: Option<&ValidatedPolicy>,
    catalog: &'a ValidatedCatalog,
) -> TechnicalBrandResolution<'a> {
    let inquiry_opt = classification
        .inquiry
        .clone()
        .or_else(|| extract_inquiry_vendor_fallback(&device.hardware_ids));
    let usb_vid = effective_usb_vid(device, classification);
    let usb_vid_hex = usb_vid.map(|v| format!("{v:04X}"));
    let vid_brands = usb_vid.map_or(&[][..], |v| catalog.brands_for_vid(v));

    let Some(inq) = inquiry_opt else {
        if let Some(b) = device
            .hardware_ids
            .iter()
            .filter_map(|h| catalog.brand_for_hardware_id(h))
            .find(|&b| vid_brands.is_empty() || vid_brands.iter().any(|vb| vb == b))
        {
            return TechnicalBrandResolution::Matched {
                brand_id: b,
                inquiry: None,
                usb_vid_hex,
                via_uasp_or_hwid: true,
                conflicting_vid_brands: None,
            };
        }
        return TechnicalBrandResolution::MissingIdentity;
    };

    let vendor = inq.vendor_display();
    let mut via_uasp_or_hwid = false;
    let mut resolved_brand = catalog.brand_for_inquiry_field(&inq.vendor_field);

    if resolved_brand.is_none() && catalog.is_generic_vendor(&inq.vendor_field) {
        if !vid_brands.is_empty() {
            for vb in vid_brands {
                if let Some(entry) = catalog.brand(vb) {
                    let prod_matches = inq.product_display().as_deref().is_some_and(|p| {
                        let p_upper = p.to_ascii_uppercase();
                        p_upper.contains(&entry.id.to_ascii_uppercase())
                            || p_upper.contains(&entry.display_name.to_ascii_uppercase())
                    }) || inq.product_field.as_deref().is_some_and(|p| {
                        let p_upper = p.to_ascii_uppercase();
                        p_upper.contains(&entry.id.to_ascii_uppercase())
                            || p_upper.contains(&entry.display_name.to_ascii_uppercase())
                    });
                    if prod_matches {
                        resolved_brand = Some(vb.as_str());
                        via_uasp_or_hwid = true;
                        break;
                    }
                }
            }
        }
        if resolved_brand.is_none() {
            let hwid_brand = device
                .hardware_ids
                .iter()
                .filter_map(|h| catalog.brand_for_hardware_id(h))
                .find(|&b| {
                    let configured = policy.is_none_or(|p| p.brand_allowed(b) || p.brand_denied(b));
                    let vid_corroborated = vid_brands.iter().any(|vb| vb == b);
                    vid_corroborated && (configured || b != "vendorc")
                });
            if let Some(b) = hwid_brand {
                resolved_brand = Some(b);
                via_uasp_or_hwid = true;
            } else {
                return TechnicalBrandResolution::GenericVendor {
                    vendor,
                    inquiry: inq,
                };
            }
        }
    }

    if resolved_brand.is_none()
        && let Some(b) = device
            .hardware_ids
            .iter()
            .filter_map(|h| catalog.brand_for_hardware_id(h))
            .next()
    {
        resolved_brand = Some(b);
        via_uasp_or_hwid = true;
    }

    match resolved_brand {
        None => TechnicalBrandResolution::UnknownVendor {
            vendor,
            inquiry: inq,
        },
        Some(brand) => {
            let conflicting_vid_brands =
                if !vid_brands.is_empty() && !vid_brands.iter().any(|x| x == brand) {
                    Some(vid_brands.to_vec())
                } else {
                    None
                };
            TechnicalBrandResolution::Matched {
                brand_id: brand,
                inquiry: Some(inq),
                usb_vid_hex,
                via_uasp_or_hwid,
                conflicting_vid_brands,
            }
        }
    }
}

/// Verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Storage access would be permitted.
    Allow,
    /// Storage access would be denied.
    Deny,
    /// The device is not subject to the storage policy.
    NotApplicable,
}

/// Why a verdict was reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DecisionReason {
    /// Vendor-level INQUIRY ID matches an enabled, allowed brand.
    BrandAllowed {
        /// Brand id.
        brand_id: String,
    },
    /// Identified as a catalog brand the policy explicitly denies.
    BrandDenied {
        /// Brand id.
        brand_id: String,
    },
    /// Identified as a catalog brand that is not allowed (or disabled).
    BrandNotAllowed {
        /// Brand id.
        brand_id: String,
    },
    /// INQUIRY vendor matches an allowed brand, but the USB ancestor VID
    /// belongs to a different catalog manufacturer (fail-closed deny).
    ConflictingIdentifiers {
        /// Brand matched by INQUIRY vendor.
        inquiry_brand: String,
        /// Hex USB VID of the USB ancestor (e.g. `"0951"`).
        usb_vid: String,
        /// Catalog brand(s) associated with `usb_vid`.
        vid_brands: Vec<String>,
    },
    /// The INQUIRY vendor is not in the catalog.
    UnknownManufacturer {
        /// Vendor as displayed.
        vendor: String,
    },
    /// The INQUIRY vendor is a reserved generic value.
    GenericVendorIdentity {
        /// Vendor as displayed.
        vendor: String,
    },
    /// No vendor-level hardware ID could be recovered.
    MissingEnforceableIdentity,
    /// Storage-like device whose scope is not yet decided; default deny.
    ScopeDecisionPending,
    /// Not storage, or system storage, or a storage interface node.
    NotInScope,
}

/// Evidence strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// The identifier the decision (and the OS rule) is based on.
    Enforceable,
    /// Agrees with the decision but is not used by it.
    Corroborating,
    /// Weak textual similarity. Never used for authorization.
    Hint,
    /// Something an administrator should look at.
    Warning,
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Strength.
    pub kind: EvidenceKind,
    /// Field the evidence came from.
    pub source: String,
    /// Description.
    pub detail: String,
}

/// Enforcement status attached to every decision produced by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementStatus {
    /// Simulation only — nothing was enforced. The only value this crate
    /// ever produces.
    NotEnforcedSimulation,
}

/// A policy decision for one device node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Device instance ID.
    pub instance_id: String,
    /// Classification.
    pub classification: Classification,
    /// Verdict.
    pub verdict: Verdict,
    /// Reason.
    pub reason: DecisionReason,
    /// Evidence.
    pub evidence: Vec<Evidence>,
    /// Policy version used.
    pub policy_version: u64,
    /// Catalog version used.
    pub catalog_version: String,
    /// Policy mode.
    pub mode: PolicyMode,
    /// Always [`EnforcementStatus::NotEnforcedSimulation`].
    pub enforcement: EnforcementStatus,
}

fn ev(kind: EvidenceKind, source: &str, detail: String) -> Evidence {
    Evidence {
        kind,
        source: source.to_owned(),
        detail,
    }
}

fn identity_verdict(
    device: &DeviceRecord,
    classification: &Classification,
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
    evidence: &mut Vec<Evidence>,
) -> (Verdict, DecisionReason) {
    let resolved = resolve_technical_device_brand(device, classification, Some(policy), catalog);
    let record_inquiry_evidence = |inq: &InquiryIdentity,
                                   via_uasp: bool,
                                   entry_name: Option<&str>,
                                   usb_vid: Option<&str>,
                                   evidence: &mut Vec<Evidence>| {
        evidence.push(ev(
            EvidenceKind::Enforceable,
            "hardware_ids",
            format!("vendor-level hardware ID {:?}", inq.vendor_level_id),
        ));
        if inq.namespace.shared_with_internal_disks() {
            evidence.push(ev(
                EvidenceKind::Warning,
                "hardware_ids",
                "SCSI-namespace ID: shared with internal/virtual disks; UASP enumeration not yet observed on hardware".into(),
            ));
        }
        if via_uasp
            && let (Some(name), Some(vid)) = (entry_name, usb_vid)
            && catalog.is_generic_vendor(&inq.vendor_field)
        {
            evidence.push(ev(
                EvidenceKind::Corroborating,
                "uasp_brand_resolved",
                format!(
                    "generic INQUIRY vendor {:?} resolved to brand {:?} via USB VID {} and product identifier",
                    inq.vendor_display(),
                    name,
                    vid
                ),
            ));
        }
    };

    match resolved {
        TechnicalBrandResolution::MissingIdentity => {
            evidence.push(ev(
                EvidenceKind::Warning,
                "hardware_ids",
                "no vendor-level USBSTOR/SCSI hardware ID found; brand cannot be determined".into(),
            ));
            (Verdict::Deny, DecisionReason::MissingEnforceableIdentity)
        }
        TechnicalBrandResolution::GenericVendor { vendor, inquiry } => {
            record_inquiry_evidence(&inquiry, false, None, None, evidence);
            match policy.policy().enforcement_mode {
                crate::policy::PolicyEnforcementMode::DefaultAllow => (
                    Verdict::Allow,
                    DecisionReason::GenericVendorIdentity { vendor },
                ),
                crate::policy::PolicyEnforcementMode::DefaultDeny => (
                    Verdict::Deny,
                    DecisionReason::GenericVendorIdentity { vendor },
                ),
            }
        }
        TechnicalBrandResolution::UnknownVendor { vendor, inquiry } => {
            record_inquiry_evidence(&inquiry, false, None, None, evidence);
            match policy.policy().enforcement_mode {
                crate::policy::PolicyEnforcementMode::DefaultAllow => (
                    Verdict::Allow,
                    DecisionReason::UnknownManufacturer { vendor },
                ),
                crate::policy::PolicyEnforcementMode::DefaultDeny => (
                    Verdict::Deny,
                    DecisionReason::UnknownManufacturer { vendor },
                ),
            }
        }
        TechnicalBrandResolution::Matched {
            brand_id: brand,
            inquiry,
            usb_vid_hex,
            via_uasp_or_hwid,
            conflicting_vid_brands,
        } => {
            if let Some(ref inq) = inquiry {
                let entry_name = catalog.brand(brand).map(|b| b.display_name.as_str());
                record_inquiry_evidence(
                    inq,
                    via_uasp_or_hwid,
                    entry_name,
                    usb_vid_hex.as_deref(),
                    evidence,
                );
            }
            if policy.brand_denied(brand) {
                (
                    Verdict::Deny,
                    DecisionReason::BrandDenied {
                        brand_id: brand.to_owned(),
                    },
                )
            } else if policy.brand_allowed(brand) {
                if let (Some(vid), Some(vid_brands)) = (usb_vid_hex, conflicting_vid_brands) {
                    return (
                        Verdict::Deny,
                        DecisionReason::ConflictingIdentifiers {
                            inquiry_brand: brand.to_owned(),
                            usb_vid: vid,
                            vid_brands,
                        },
                    );
                }
                (
                    Verdict::Allow,
                    DecisionReason::BrandAllowed {
                        brand_id: brand.to_owned(),
                    },
                )
            } else {
                match policy.policy().enforcement_mode {
                    crate::policy::PolicyEnforcementMode::DefaultAllow => (
                        Verdict::Allow,
                        DecisionReason::BrandNotAllowed {
                            brand_id: brand.to_owned(),
                        },
                    ),
                    crate::policy::PolicyEnforcementMode::DefaultDeny => (
                        Verdict::Deny,
                        DecisionReason::BrandNotAllowed {
                            brand_id: brand.to_owned(),
                        },
                    ),
                }
            }
        }
    }
}

fn add_corroboration(
    device: &DeviceRecord,
    classification: &Classification,
    reason: &DecisionReason,
    catalog: &ValidatedCatalog,
    evidence: &mut Vec<Evidence>,
) {
    let matched_brand = match reason {
        DecisionReason::BrandAllowed { brand_id }
        | DecisionReason::BrandDenied { brand_id }
        | DecisionReason::BrandNotAllowed { brand_id } => Some(brand_id.as_str()),
        _ => None,
    };
    if let DecisionReason::ConflictingIdentifiers {
        inquiry_brand,
        usb_vid,
        vid_brands,
    } = reason
    {
        evidence.push(ev(
            EvidenceKind::Warning,
            "usb_vid",
            format!(
                "USB VID {usb_vid} belongs to catalog brand(s) {vid_brands:?}, conflicting with INQUIRY brand {inquiry_brand:?}; failed closed (deny)"
            ),
        ));
    } else if let Some(usb) = &classification.usb_ancestor {
        let vid_brands = catalog.brands_for_vid(usb.ids.vid);
        let vid = usb.ids.vid_hex();
        match (matched_brand, vid_brands.is_empty()) {
            (Some(b), false) if vid_brands.iter().any(|x| x == b) => evidence.push(ev(
                EvidenceKind::Corroborating,
                "usb_vid",
                format!("USB VID {vid} is listed for brand {b:?} in the catalog"),
            )),
            (Some(b), _) => evidence.push(ev(
                EvidenceKind::Warning,
                "usb_vid",
                format!(
                    "USB VID {vid} does not corroborate brand {b:?} (bridge chip, OEM controller, or spoofing); verdict unchanged because the OS rule matches only the INQUIRY vendor"
                ),
            )),
            (None, false) => evidence.push(ev(
                EvidenceKind::Hint,
                "usb_vid",
                format!("USB VID {vid} is listed for {vid_brands:?}; VID alone never authorizes"),
            )),
            (None, true) => {}
        }
    }
    let texts = [
        ("friendly_name", device.friendly_name.as_deref()),
        (
            "bus_reported_description",
            device.bus_reported_description.as_deref(),
        ),
    ];
    for (field, text) in texts {
        let Some(text) = text else { continue };
        let lower = text.to_lowercase();
        for brand in &catalog.catalog().brands {
            let hit = std::iter::once(&brand.display_name)
                .chain(brand.aliases.iter())
                .any(|a| !a.trim().is_empty() && lower.contains(&a.to_lowercase()));
            if hit {
                evidence.push(ev(
                    EvidenceKind::Hint,
                    field,
                    format!(
                        "text {text:?} resembles brand {:?}; names never authorize",
                        brand.id
                    ),
                ));
            }
        }
    }
}

/// Evaluate one device.
#[must_use]
pub fn evaluate_device(
    classification: Classification,
    device: &DeviceRecord,
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
) -> Decision {
    let mut evidence = Vec::new();
    let (verdict, reason) = match classification.category.scope() {
        StorageScope::NotInScope => (Verdict::NotApplicable, DecisionReason::NotInScope),
        StorageScope::ScopeDecisionPending => {
            evidence.push(ev(
                EvidenceKind::Warning,
                "classification",
                format!(
                    "{:?} is storage-capable but outside the brand policy scope; default deny pending an explicit scope decision",
                    classification.category
                ),
            ));
            (Verdict::Deny, DecisionReason::ScopeDecisionPending)
        }
        StorageScope::InScope => {
            if classification.category == DeviceCategory::StorageAttachmentUnknown {
                evidence.push(ev(
                    EvidenceKind::Warning,
                    "parent_instance_id",
                    "parent chain is broken or unreadable; USB vs. internal attachment cannot be proven, so the device is treated as in scope (fail-closed)".into(),
                ));
            }
            identity_verdict(device, &classification, policy, catalog, &mut evidence)
        }
    };
    if matches!(
        classification.category,
        DeviceCategory::UsbStorageDisk { .. }
    ) {
        add_corroboration(device, &classification, &reason, catalog, &mut evidence);
    }
    Decision {
        instance_id: device.instance_id.clone(),
        classification,
        verdict,
        reason,
        evidence,
        policy_version: policy.policy().policy_version,
        catalog_version: catalog.catalog().catalog_version.clone(),
        mode: policy.policy().mode,
        enforcement: EnforcementStatus::NotEnforcedSimulation,
    }
}

/// Evaluate every device in a snapshot.
#[must_use]
pub fn evaluate_snapshot(
    snapshot: &DeviceSnapshot,
    policy: &ValidatedPolicy,
    catalog: &ValidatedCatalog,
) -> Vec<Decision> {
    let index = snapshot.index();
    snapshot
        .devices
        .iter()
        .map(|d| evaluate_device(classify(&index, d), d, policy, catalog))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::SnapshotSource;
    use crate::plan::{ModelOutcome, check_consistency, compile_plan};

    const CATALOG: &str = include_str!("../../../config/manufacturer-catalog.json");
    const POLICY: &str = include_str!("../../../config/policy.example.json");

    fn load_state() -> (ValidatedCatalog, ValidatedPolicy) {
        let cat = ValidatedCatalog::from_json(CATALOG).expect("catalog valid");
        let pol = ValidatedPolicy::from_json(POLICY, &cat).expect("policy valid");
        (cat, pol)
    }

    fn usb_disk_snapshot(vid: &str, pid: &str, vendor8: &str, prod16: &str) -> DeviceSnapshot {
        let usb_id = format!("USB\\VID_{vid}&PID_{pid}\\SERIAL0001");
        let disk_id = format!("USBSTOR\\Disk&Ven_{vendor8}&Prod_{prod16}&Rev_1.00\\SERIAL0001&0");
        serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "source": SnapshotSource::Synthetic { description: "evaluate unit test".into() },
            "devices": [
                {
                    "instance_id": usb_id,
                    "class_guid": "{36fc9e60-c465-11cf-8056-444553540000}",
                    "class_name": "USB",
                    "service": "USBSTOR",
                    "hardware_ids": [format!("USB\\VID_{vid}&PID_{pid}")],
                    "present": true
                },
                {
                    "instance_id": disk_id,
                    "parent_instance_id": usb_id,
                    "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
                    "class_name": "DiskDrive",
                    "service": "disk",
                    "hardware_ids": [
                        format!("USBSTOR\\Disk{vendor8}{prod16}1.00"),
                        format!("USBSTOR\\Disk{vendor8}{prod16}"),
                        format!("USBSTOR\\Disk{vendor8}"),
                        "GenDisk"
                    ],
                    "present": true
                }
            ]
        }))
        .expect("snapshot valid")
    }

    #[test]
    fn conflicting_kingston_vid_with_sandisk_inquiry_fails_closed() {
        let (cat, pol) = load_state();
        let snap = usb_disk_snapshot("0951", "1666", "SanDisk_", "DataTraveler_3.0");
        let decisions = evaluate_snapshot(&snap, &pol, &cat);
        let disk = &decisions[1];
        assert_eq!(disk.verdict, Verdict::Deny);
        assert_eq!(
            disk.reason,
            DecisionReason::ConflictingIdentifiers {
                inquiry_brand: "sandisk".into(),
                usb_vid: "0951".into(),
                vid_brands: vec!["kingston".into()],
            }
        );
        assert!(
            disk.evidence
                .iter()
                .any(|e| e.kind == EvidenceKind::Warning && e.source == "usb_vid")
        );

        // Consistency check surfaces the OS INQUIRY-only allow gap explicitly.
        let plan = compile_plan(&pol, &cat, Some(&snap));
        let gaps = check_consistency(&plan, &snap, &decisions);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].kind, "enforcement_gap");
        assert!(matches!(gaps[0].model, ModelOutcome::Allowed { .. }));
    }

    #[test]
    fn conflicting_seagate_vid_with_sandisk_inquiry_fails_closed() {
        let (cat, pol) = load_state();
        let snap = usb_disk_snapshot("0BC2", "2344", "SanDisk_", "Fake_Ultra______");
        let decisions = evaluate_snapshot(&snap, &pol, &cat);
        let disk = &decisions[1];
        assert_eq!(disk.verdict, Verdict::Deny);
        assert_eq!(
            disk.reason,
            DecisionReason::ConflictingIdentifiers {
                inquiry_brand: "sandisk".into(),
                usb_vid: "0BC2".into(),
                vid_brands: vec!["seagate".into()],
            }
        );
    }

    #[test]
    fn vm_observed_vendorc_and_kingston_and_internal_nvme_behave_as_specified() {
        let (cat, pol) = load_state();
        // VendorC 346D:5678 (USB stick with generic controller descriptors) -> Deny
        let vendorc = usb_disk_snapshot("346D", "5678", "VendorC_", "ProductCode_____");
        let dec_vc = &evaluate_snapshot(&vendorc, &pol, &cat)[1];
        assert_eq!(dec_vc.verdict, Verdict::Deny);
        assert_eq!(
            dec_vc.reason,
            DecisionReason::GenericVendorIdentity {
                vendor: "VendorC".into()
            }
        );

        // Kingston 0951:1666 -> Explicit BrandDenied
        let kingston = usb_disk_snapshot("0951", "1666", "Kingston", "DataTraveler_3.0");
        let dec_k = &evaluate_snapshot(&kingston, &pol, &cat)[1];
        assert_eq!(dec_k.verdict, Verdict::Deny);
        assert_eq!(
            dec_k.reason,
            DecisionReason::BrandDenied {
                brand_id: "kingston".into()
            }
        );

        // VMware NVMe boot disk under PCI\VEN_15AD&DEV_07F0 -> NotApplicable
        let nvme_snap: DeviceSnapshot = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "source": SnapshotSource::Synthetic { description: "vmware nvme".into() },
            "devices": [
                {
                    "instance_id": "PCI\\VEN_15AD&DEV_07F0&SUBSYS_07F015AD&REV_00\\4&3A2B1C&0&00A8",
                    "class_guid": "{4d36e97b-e325-11ce-bfc1-08002be10318}",
                    "class_name": "SCSIAdapter",
                    "service": "stornvme",
                    "hardware_ids": ["PCI\\VEN_15AD&DEV_07F0"],
                    "present": true
                },
                {
                    "instance_id": "SCSI\\DISK&VEN_NVME&PROD_VMWARE_VIRTUAL_N\\5&25A13950&0&000000",
                    "parent_instance_id": "PCI\\VEN_15AD&DEV_07F0&SUBSYS_07F015AD&REV_00\\4&3A2B1C&0&00A8",
                    "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
                    "class_name": "DiskDrive",
                    "service": "disk",
                    "hardware_ids": ["SCSI\\DiskNVMe____VMware_Virtual_N", "SCSI\\DiskNVMe____", "GenDisk"],
                    "present": true
                }
            ]
        }))
        .expect("nvme snapshot");
        let dec_nvme = &evaluate_snapshot(&nvme_snap, &pol, &cat)[1];
        assert_eq!(
            dec_nvme.classification.category,
            DeviceCategory::SystemOrNonUsbStorage
        );
        assert_eq!(dec_nvme.verdict, Verdict::NotApplicable);
        assert_eq!(dec_nvme.reason, DecisionReason::NotInScope);
    }
}
