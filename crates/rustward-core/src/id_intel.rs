//! Windows Plug and Play identifier intelligence and generic-ID filtering.
//!
//! This module separates PnP identifier strings into distinct categories,
//! preserves candidate strings verbatim without mutating internal whitespace
//! or underscores, and strictly blocks generic class/bus/storage identifiers
//! from being promoted into enforceable Windows allow or deny rules.

use crate::device::DeviceRecord;
use crate::ids::parse_inquiry_identity;
use serde::{Deserialize, Serialize};

/// Semantic category of an identifier associated with a USB storage device or brand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentifierCategory {
    /// Specific vendor/product PnP hardware identifier (e.g. `USBSTOR\DiskKingston...`,
    /// `SCSI\Disk_____USB_SanDisk_3.2Gen1`, `USB\VID_0781&PID_55A3`).
    VendorSpecificHardwareId,
    /// Compatible identifier reported by Windows PnP (never sole manufacturer authority).
    CompatibleId,
    /// Specific Windows PnP device instance identifier (`<Enumerator>\<DeviceID>\<Instance>`).
    DeviceInstanceId,
    /// Windows PnP parent device instance identifier.
    ParentId,
    /// Windows PnP container GUID linking functions of one physical device.
    ContainerId,
    /// Generic storage / USB mass-storage class identifier (`GenDisk`, `USBSTOR\Gen Disk`,
    /// `SCSI\Disk`, `USB\Class_08*`, etc.). Never allowed into `AllowDeviceIDs` or brand deny rules.
    GenericStorageId,
    /// Human-readable friendly name or bus-reported product description (UI/diagnostic only).
    FriendlyName,
    /// Manufacturer catalog search alias (UI/search only; never authenticates hardware).
    ManufacturerAlias,
    /// Short or non-PnP token (`gisa`, `pola`, etc.) awaiting hardware correlation; never active.
    UnverifiedToken,
}

/// Classification outcome for a single candidate or observed identifier string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedIdentifier {
    /// Verbatim identifier value (whitespace and underscores preserved intact).
    pub raw_value: String,
    /// Semantic identifier category.
    pub category: IdentifierCategory,
    /// True when the string matches a generic class/bus/storage identifier.
    pub generic: bool,
    /// True when this string is structurally safe and specific enough to enforce in Windows GPO.
    pub enforceable: bool,
    /// Optional human-readable diagnostic rationale when excluded or downgraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Generic / non-vendor hardware or compatible identifiers that must NEVER be placed
/// into Windows `AllowDeviceIDs` or cross-brand `DenyDeviceIDs` rules.
const GENERIC_EXACT_PATTERNS: &[&str] = &[
    "GENDISK",
    "GEN DISK",
    "GENOPTICAL",
    "GENCDROM",
    "DISK",
    "CDROM",
    "RAW",
    "TAPE",
    "USBSTOR\\GENDISK",
    "USBSTOR\\GEN DISK",
    "USBSTOR\\GENOPTICAL",
    "USBSTOR\\GENCDROM",
    "USBSTOR\\DISK",
    "USBSTOR\\RAW",
    "UASPSTOR\\GENDISK",
    "UASPSTOR\\GEN DISK",
    "SCSI\\GENDISK",
    "SCSI\\GEN DISK",
    "SCSI\\DISK",
    "SCSI\\RAW",
    "SCSI\\CDROM",
    "SCSI\\DISK_____USB",
    "SCSI\\_____USB",
    "SCSI\\DISKUSB_____",
    "SCSI\\USB_____",
    "SCSI\\DISKGENERIC_",
    "SCSI\\GENERIC_",
    "USBSTOR\\DISKGENERIC_",
    "USBSTOR\\GENERIC_",
    "USBSTOR\\DISKUSB_____",
    "USBSTOR\\USB_____",
];

/// Returns `true` if `value` is a generic class/bus/storage identifier, wildcard, or
/// placeholder vendor token that must never become an `AllowDeviceIDs` or brand deny entry.
#[must_use]
pub fn is_generic_storage_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('*') || trimmed.contains('?') {
        return true;
    }

    let upper = trimmed.to_ascii_uppercase();
    if GENERIC_EXACT_PATTERNS.iter().any(|pat| upper == *pat) {
        return true;
    }

    // USB mass storage class IDs (`USB\Class_08...`) or generic USB interface compatible IDs
    // match every BOT/UASP thumb drive regardless of vendor.
    if upper.starts_with("USB\\CLASS_")
        || upper.starts_with("USB\\COMPOSITE")
        || upper.starts_with("USB\\DEVCLASS_")
        || upper.starts_with("USB\\MS_")
    {
        return true;
    }

    // SCSI / USBSTOR IDs that collapse to an empty or purely generic INQUIRY vendor.
    let collapsed: String = upper.chars().filter(|c| *c != '_' && *c != ' ').collect();
    if collapsed.is_empty()
        || matches!(
            collapsed.as_str(),
            "GENDISK"
                | "USBSTOR\\GENDISK"
                | "UASPSTOR\\GENDISK"
                | "SCSI\\DISK"
                | "SCSI\\RAW"
                | "SCSI\\DISKUSB"
                | "SCSI\\USB"
                | "USBSTOR\\DISK"
                | "USBSTOR\\DISKUSB"
                | "USBSTOR\\USB"
                | "USBSTOR\\DISKGENERIC"
                | "USBSTOR\\GENERIC"
                | "SCSI\\DISKGENERIC"
                | "SCSI\\GENERIC"
        )
    {
        return true;
    }

    // Check INQUIRY vendor portion if formatted as `<NS>\<Type><Vendor>...`
    if let Some(parsed) = parse_inquiry_identity(&[trimmed.to_owned()]) {
        let vendor_norm = parsed.vendor_display().trim().to_ascii_lowercase();
        if matches!(
            vendor_norm.as_str(),
            "" | "usb"
                | "generic"
                | "mass"
                | "storage"
                | "disk"
                | "flash"
                | "removable"
                | "unknown"
                | "standard"
                | "vendor"
                | "cardreader"
                | "sandisk_uasp_generic"
        ) {
            return true;
        }
    }

    false
}

/// Returns `true` when an identifier is a concrete, non-generic, wildcard-free PnP hardware ID
/// under a supported storage/USB bus enumerator (`USBSTOR\`, `SCSI\`, `UASPSTOR\`, or `USB\VID_`).
#[must_use]
pub fn is_enforceable_hardware_id(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 10
        || !trimmed.is_ascii()
        || trimmed.contains('*')
        || trimmed.contains('?')
        || is_generic_storage_identifier(trimmed)
    {
        return false;
    }

    let upper = trimmed.to_ascii_uppercase();
    // Never treat an instance ID (`ENUM\DEV\INSTANCE` with >= 2 backslashes) as a HardwareId.
    if upper.matches('\\').count() != 1 {
        return false;
    }

    upper.starts_with("USBSTOR\\")
        || upper.starts_with("SCSI\\")
        || upper.starts_with("UASPSTOR\\")
        || (upper.starts_with("USB\\VID_") && upper.contains("&PID_"))
}

/// Classify a raw candidate string (preserving its exact text without space/underscore mutation).
#[must_use]
pub fn classify_candidate_string(raw: &str) -> ClassifiedIdentifier {
    let raw_value = raw.to_owned();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ClassifiedIdentifier {
            raw_value,
            category: IdentifierCategory::UnverifiedToken,
            generic: true,
            enforceable: false,
            reason: Some("Boş tanımlayıcı adayı kullanılamaz.".to_owned()),
        };
    }

    if is_generic_storage_identifier(trimmed) {
        return ClassifiedIdentifier {
            raw_value,
            category: IdentifierCategory::GenericStorageId,
            generic: true,
            enforceable: false,
            reason: Some(
                "Genel depolama/sınıf kimliği asla izin veya marka ret kuralına alınmaz."
                    .to_owned(),
            ),
        };
    }

    let upper = trimmed.to_ascii_uppercase();
    let slash_count = trimmed.matches('\\').count();
    if slash_count >= 2 {
        return ClassifiedIdentifier {
            raw_value,
            category: IdentifierCategory::DeviceInstanceId,
            generic: false,
            enforceable: false,
            reason: Some(
                "Örnek kimliği (Instance ID) yalnızca belirli aygıt örneğine uygulanabilir."
                    .to_owned(),
            ),
        };
    }

    if slash_count == 1
        && (upper.starts_with("USBSTOR\\")
            || upper.starts_with("SCSI\\")
            || upper.starts_with("UASPSTOR\\")
            || upper.starts_with("USB\\VID_"))
    {
        let has_wildcard = trimmed.contains('*') || trimmed.contains('?');
        return ClassifiedIdentifier {
            raw_value,
            category: IdentifierCategory::VendorSpecificHardwareId,
            generic: false,
            enforceable: !has_wildcard && trimmed.len() >= 10 && trimmed.is_ascii(),
            reason: if has_wildcard {
                Some(
                    "Joker karakter (* / ?) içeren kalıp donanım kimliği olarak kullanılamaz."
                        .to_owned(),
                )
            } else {
                None
            },
        };
    }

    // Bare product-like tokens such as `TUBITAK_SIR_Secure_Flash0` without enumerator prefix
    if trimmed.len() >= 10 && trimmed.contains('_') {
        return ClassifiedIdentifier {
            raw_value,
            category: IdentifierCategory::CompatibleId,
            generic: false,
            enforceable: false,
            reason: Some(
                "Yol öneki (USBSTOR\\ veya SCSI\\) olmayan ikincil uyumluluk/dize adayı; canlı donanım doğrulaması gerektirir."
                    .to_owned(),
            ),
        };
    }

    ClassifiedIdentifier {
        raw_value,
        category: IdentifierCategory::UnverifiedToken,
        generic: false,
        enforceable: false,
        reason: Some(
            "Doğrulanmamış kısa belirteç; gerçek PnP kimliği eşleşmeden aktif kurala eklenmez."
                .to_owned(),
        ),
    }
}

/// Extract all categorized identifiers observed on a live or fixture [`DeviceRecord`].
#[must_use]
pub fn classify_device_identifiers(device: &DeviceRecord) -> Vec<ClassifiedIdentifier> {
    let mut out = Vec::new();

    out.push(ClassifiedIdentifier {
        raw_value: device.instance_id.clone(),
        category: IdentifierCategory::DeviceInstanceId,
        generic: false,
        enforceable: true,
        reason: None,
    });

    if let Some(parent) = &device.parent_instance_id {
        out.push(ClassifiedIdentifier {
            raw_value: parent.clone(),
            category: IdentifierCategory::ParentId,
            generic: false,
            enforceable: false,
            reason: None,
        });
    }

    if let Some(container) = &device.container_id {
        out.push(ClassifiedIdentifier {
            raw_value: container.clone(),
            category: IdentifierCategory::ContainerId,
            generic: false,
            enforceable: false,
            reason: None,
        });
    }

    for hw in &device.hardware_ids {
        let generic = is_generic_storage_identifier(hw);
        let enforceable = !generic && is_enforceable_hardware_id(hw);
        out.push(ClassifiedIdentifier {
            raw_value: hw.clone(),
            category: if generic {
                IdentifierCategory::GenericStorageId
            } else {
                IdentifierCategory::VendorSpecificHardwareId
            },
            generic,
            enforceable,
            reason: if generic {
                Some("Genel kimlik kural dışı bırakıldı.".to_owned())
            } else {
                None
            },
        });
    }

    for compat in &device.compatible_ids {
        let generic = is_generic_storage_identifier(compat);
        out.push(ClassifiedIdentifier {
            raw_value: compat.clone(),
            category: if generic {
                IdentifierCategory::GenericStorageId
            } else {
                IdentifierCategory::CompatibleId
            },
            generic,
            enforceable: false,
            reason: Some("Uyumluluk kimliği (Compatible ID) marka yetkilendirmesi için tek başına kullanılmaz.".to_owned()),
        });
    }

    for name in [
        device.friendly_name.as_deref(),
        device.bus_reported_description.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !name.trim().is_empty() {
            out.push(ClassifiedIdentifier {
                raw_value: name.to_owned(),
                category: IdentifierCategory::FriendlyName,
                generic: false,
                enforceable: false,
                reason: Some("Görünen ad yalnızca tanılama amaçlıdır.".to_owned()),
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tubitak_sir_nine_candidates_are_classified_verbatim_without_mutation() {
        let candidates = [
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

        let classified: Vec<_> = candidates
            .iter()
            .map(|c| classify_candidate_string(c))
            .collect();

        // Exact string preservation check (never replace internal spaces with underscores)
        assert_eq!(
            classified[0].raw_value,
            "USBSTOR\\Disk TUBITAK SIR_Secure_Flash0100"
        );
        assert_eq!(
            classified[1].raw_value,
            "USBSTOR\\Disk TUBITAK SIR Secure_Flash"
        );
        assert_eq!(classified[2].raw_value, "USBSTOR\\Disk TUBITAK");
        assert_eq!(
            classified[0].category,
            IdentifierCategory::VendorSpecificHardwareId
        );
        assert_eq!(
            classified[1].category,
            IdentifierCategory::VendorSpecificHardwareId
        );
        assert_eq!(
            classified[2].category,
            IdentifierCategory::VendorSpecificHardwareId
        );
        assert_eq!(
            classified[3].category,
            IdentifierCategory::VendorSpecificHardwareId
        );

        assert_eq!(classified[4].category, IdentifierCategory::CompatibleId);
        assert!(!classified[4].enforceable);

        assert_eq!(classified[5].category, IdentifierCategory::GenericStorageId);
        assert!(classified[5].generic);
        assert!(!classified[5].enforceable);

        assert_eq!(classified[6].category, IdentifierCategory::UnverifiedToken);
        assert!(!classified[6].enforceable);

        assert_eq!(classified[7].category, IdentifierCategory::UnverifiedToken);
        assert!(!classified[7].enforceable);

        assert_eq!(classified[8].category, IdentifierCategory::GenericStorageId);
        assert!(classified[8].generic);
        assert!(!classified[8].enforceable);
    }

    #[test]
    fn generic_storage_identifiers_are_strictly_rejected() {
        for bad in [
            "GenDisk",
            "Gen Disk",
            "USBSTOR\\GenDisk",
            "USBSTOR\\Gen Disk",
            "SCSI\\Disk",
            "SCSI\\RAW",
            "SCSI\\Disk_____USB",
            "SCSI\\_____USB",
            "USB\\Class_08&SubClass_06&Prot_50",
            "USB\\Class_08*",
            "USB\\VID_0781&PID_55A3*",
        ] {
            assert!(
                is_generic_storage_identifier(bad),
                "{bad} must be flagged generic/unsafe"
            );
            assert!(
                !is_enforceable_hardware_id(bad),
                "{bad} must not be enforceable"
            );
        }

        // Real SanDisk UASP & Kingston & VendorC Hardware IDs pass
        for good in [
            "SCSI\\Disk_____USB_SanDisk_3.2Gen1",
            "SCSI\\Disk_____USB_SanDisk_3.2Gen11.00",
            "SCSI\\_____USB_SanDisk_3.2Gen11",
            "USBSTOR\\DiskKingstonDataTraveler_3.0PMAP",
            "USBSTOR\\DiskKingston",
            "USBSTOR\\DiskVendorC_ProductCode_____3.20",
            "USB\\VID_0781&PID_55A3",
            "USB\\VID_346D&PID_5678",
        ] {
            assert!(
                !is_generic_storage_identifier(good),
                "{good} must not be generic"
            );
            assert!(
                is_enforceable_hardware_id(good),
                "{good} must be enforceable"
            );
        }
    }
}
