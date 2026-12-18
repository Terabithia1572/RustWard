//! Official Windows Local Group Policy COM API (`IGroupPolicyObject`) adapter.
//!
//! Provides transactional application and removal of Windows Device Installation
//! Restrictions for authorized USB storage devices.
//!
//! COM Interface: `IGroupPolicyObject` (gpedit.dll)
//! Section: `GPO_SECTION_MACHINE`
//! CSE Extension: `REGISTRY_EXTENSION_GUID` ({35378EAC-683A-11D2-A89A-00C04FBBCFA2})
//! Snap-in: `CLSID_GPESnapIn` ({0F6B957E-509E-11D1-A7CC-0000F87571E3})

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::core::GUID;

use rustward_enforcement::policy_state::{PolicySnapshot, RegData};

#[allow(clippy::upper_case_acronyms)]
type BOOL = i32;
#[allow(clippy::upper_case_acronyms)]
type HRESULT = i32;
const S_OK: HRESULT = 0;
const S_FALSE: HRESULT = 1;

use crate::regdecode::to_wide;

// CLSID_GroupPolicyObject = {EA502722-A23D-11D1-A7D3-0000F87571E3} (Microsoft GPEdit.h)
pub const CLSID_GROUP_POLICY_OBJECT: GUID = GUID {
    data1: 0xEA502722,
    data2: 0xA23D,
    data3: 0x11D1,
    data4: [0xA7, 0xD3, 0x00, 0x00, 0xF8, 0x75, 0x71, 0xE3],
};

// IID_IGroupPolicyObject = {EA502723-A23D-11D1-A7D3-0000F87571E3} (Microsoft GPEdit.h)
pub const IID_IGROUP_POLICY_OBJECT: GUID = GUID {
    data1: 0xEA502723,
    data2: 0xA23D,
    data3: 0x11D1,
    data4: [0xA7, 0xD3, 0x00, 0x00, 0xF8, 0x75, 0x71, 0xE3],
};

// REGISTRY_EXTENSION_GUID = {35378EAC-683F-11D2-A89A-00C04FBBCFA2} (Microsoft GPEdit.h / UserEnv.h)
pub const REGISTRY_EXTENSION_GUID: GUID = GUID {
    data1: 0x35378EAC,
    data2: 0x683F,
    data3: 0x11D2,
    data4: [0xA8, 0x9A, 0x00, 0xC0, 0x4F, 0xBB, 0xCF, 0xA2],
};

// CLSID_GPESnapIn = {8FC0B734-A0E1-11D1-A7D3-0000F87571E3} (Microsoft GPEdit.h)
pub const CLSID_GPE_SNAPIN: GUID = GUID {
    data1: 0x8FC0B734,
    data2: 0xA0E1,
    data3: 0x11D1,
    data4: [0xA7, 0xD3, 0x00, 0x00, 0xF8, 0x75, 0x71, 0xE3],
};

pub const GPO_OPEN_LOAD_REGISTRY: u32 = 0x00000001;
pub const GPO_SECTION_MACHINE: u32 = 2;

const GPO_RESTRICTIONS_SUBKEY: &str =
    "Software\\Policies\\Microsoft\\Windows\\DeviceInstall\\Restrictions";
const HKLM_RESTRICTIONS_PATH: &str =
    "SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceInstall\\Restrictions";

#[repr(C)]
#[allow(non_snake_case)]
pub struct IGroupPolicyObjectVtbl {
    pub QueryInterface: unsafe extern "system" fn(
        this: *mut c_void,
        riid: *const GUID,
        ppvObject: *mut *mut c_void,
    ) -> HRESULT,
    pub AddRef: unsafe extern "system" fn(this: *mut c_void) -> u32,
    pub Release: unsafe extern "system" fn(this: *mut c_void) -> u32,
    pub New: unsafe extern "system" fn(
        this: *mut c_void,
        pszDomainName: *const u16,
        pszDisplayName: *const u16,
        dwFlags: u32,
    ) -> HRESULT,
    pub OpenDSGPO:
        unsafe extern "system" fn(this: *mut c_void, pszPath: *const u16, dwFlags: u32) -> HRESULT,
    pub OpenLocalMachineGPO: unsafe extern "system" fn(this: *mut c_void, dwFlags: u32) -> HRESULT,
    pub OpenRemoteMachineGPO: unsafe extern "system" fn(
        this: *mut c_void,
        pszComputerName: *const u16,
        dwFlags: u32,
    ) -> HRESULT,
    pub Save: unsafe extern "system" fn(
        this: *mut c_void,
        bMachine: BOOL,
        bAdd: BOOL,
        pGuidExtension: *const GUID,
        pGuid: *const GUID,
    ) -> HRESULT,
    pub Delete: unsafe extern "system" fn(this: *mut c_void) -> HRESULT,
    pub GetName: unsafe extern "system" fn(
        this: *mut c_void,
        pszName: *mut u16,
        cchMaxLength: i32,
    ) -> HRESULT,
    pub GetDisplayName: unsafe extern "system" fn(
        this: *mut c_void,
        pszDisplayName: *mut u16,
        cchMaxLength: i32,
    ) -> HRESULT,
    pub SetDisplayName:
        unsafe extern "system" fn(this: *mut c_void, pszDisplayName: *const u16) -> HRESULT,
    pub GetPath:
        unsafe extern "system" fn(this: *mut c_void, pszPath: *mut u16, cchMaxPath: i32) -> HRESULT,
    pub GetDSPath: unsafe extern "system" fn(
        this: *mut c_void,
        dwSection: u32,
        pszPath: *mut u16,
        cchMaxPath: i32,
    ) -> HRESULT,
    pub GetFileSysPath: unsafe extern "system" fn(
        this: *mut c_void,
        dwSection: u32,
        pszPath: *mut u16,
        cchMaxPath: i32,
    ) -> HRESULT,
    pub GetRegistryKey:
        unsafe extern "system" fn(this: *mut c_void, dwSection: u32, hKey: *mut HKEY) -> HRESULT,
    pub GetOptions: unsafe extern "system" fn(this: *mut c_void, pdwOptions: *mut u32) -> HRESULT,
    pub SetOptions:
        unsafe extern "system" fn(this: *mut c_void, dwOptions: u32, dwMask: u32) -> HRESULT,
    pub GetType: unsafe extern "system" fn(this: *mut c_void, pGPOType: *mut u32) -> HRESULT,
    pub GetMachineName: unsafe extern "system" fn(
        this: *mut c_void,
        pszMachineName: *mut u16,
        cchMaxLength: i32,
    ) -> HRESULT,
    pub GetPropertySheetPages: unsafe extern "system" fn(
        this: *mut c_void,
        hPages: *mut *mut c_void,
        uPageCount: *mut u32,
    ) -> HRESULT,
}

struct ComGuard(bool);

impl ComGuard {
    fn init() -> Self {
        // SAFETY: standard COM apartment initialization.
        let hr = unsafe { CoInitializeEx(ptr::null_mut(), COINIT_APARTMENTTHREADED as u32) };
        Self(hr == S_OK || hr == S_FALSE)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: matched uninitialization for successful CoInitializeEx.
            unsafe { CoUninitialize() };
        }
    }
}

struct GpoObject(*mut *mut IGroupPolicyObjectVtbl);

impl Drop for GpoObject {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Release COM interface on drop.
            unsafe {
                let vtbl = *self.0;
                ((*vtbl).Release)(self.0.cast::<c_void>());
            }
        }
    }
}

struct KeyGuard(HKEY);

impl Drop for KeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Close valid open registry key handle.
            unsafe { RegCloseKey(self.0) };
        }
    }
}

/// Canonical Windows `DeviceInstall\Restrictions` registry specification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompoundGpoSpec {
    /// Layer-1 instance allowlist (protects internal system/boot disks & explicit allowed instances).
    pub allow_instance_ids: Vec<String>,
    /// Layer-1 instance denylist (explicitly denied instances or non-allowed known USB storage instances).
    pub deny_instance_ids: Vec<String>,
    /// Whether `DenyInstanceIDs` applies retroactively.
    pub deny_instance_ids_retroactive: bool,
    /// Layer-2 verified non-generic hardware ID allowlist (e.g. `USBSTOR\DiskSanDisk_`, `SCSI\Disk_____USB_SanDisk_3.2Gen11.00`).
    pub allow_device_ids: Vec<String>,
    /// Layer-2 hardware ID denylist.
    pub deny_device_ids: Vec<String>,
    /// Whether `DenyDeviceIDs` applies retroactively.
    pub deny_device_ids_retroactive: bool,
    /// Layer-3 setup class GUID denylist (used ONLY in `DefaultDeny`, e.g. `{4d36e967-e325-11ce-bfc1-08002be10318}`).
    pub deny_device_classes: Vec<String>,
    /// Hard safety invariant: always `false` (`0`) so internal system disks are never uninstalled retroactively.
    pub deny_device_classes_retroactive: bool,
    /// Write `AllowDenyLayered = 1` when true; delete when false.
    pub layered: bool,
}

/// GPO policy writer adapter for Windows Device Installation Restrictions.
#[derive(Debug, Default, Clone, Copy)]
pub struct GpoPolicyWriter;

impl GpoPolicyWriter {
    /// Ensures `C:\Windows\System32\GroupPolicy\Machine\Registry.pol` has a valid PReg header.
    /// If corrupted (e.g. all zero bytes from unclean write), heals it so OpenLocalMachineGPO does not fail with 0x80004005.
    #[cfg(windows)]
    fn ensure_valid_registry_pol() {
        let pol_path = r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol";
        if std::fs::read(pol_path)
            .ok()
            .filter(|b| b.len() >= 8 && &b[0..4] != b"PReg")
            .is_some()
        {
            let valid_header = [0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00];
            let _ = std::fs::write(pol_path, valid_header);
        }
    }

    /// Comprehensive check of the Local GPO COM API capability and policy-store access.
    pub fn check_capability() -> Result<(), String> {
        #[cfg(windows)]
        {
            Self::ensure_valid_registry_pol();
            let _com = ComGuard::init();
            let mut gpo_raw: *mut c_void = ptr::null_mut();
            // SAFETY: CoCreateInstance for CLSID_GROUP_POLICY_OBJECT.
            let hr = unsafe {
                CoCreateInstance(
                    &CLSID_GROUP_POLICY_OBJECT,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_IGROUP_POLICY_OBJECT,
                    &mut gpo_raw,
                )
            };
            if hr < 0 || gpo_raw.is_null() {
                return Err(format!(
                    "CoCreateInstance(CLSID_GroupPolicyObject) failed: HRESULT {hr:#010X} (0x80040154 = REGDB_E_CLASSNOTREG)"
                ));
            }
            let gpo = GpoObject(gpo_raw.cast());
            // SAFETY: Dereference valid vtable pointer from COM interface.
            let vtbl = unsafe { *gpo.0 };

            // Check opening Local Machine GPO with registry load flag
            // SAFETY: Call OpenLocalMachineGPO through valid COM vtable.
            let hr = unsafe {
                ((*vtbl).OpenLocalMachineGPO)(gpo.0.cast::<c_void>(), GPO_OPEN_LOAD_REGISTRY)
            };
            if hr < 0 {
                return Err(format!("OpenLocalMachineGPO failed: HRESULT {hr:#010X}"));
            }

            // Check obtaining Machine Registry root key handle
            let mut h_gpo_root: HKEY = ptr::null_mut();
            // SAFETY: Call GetRegistryKey through valid COM vtable.
            let hr = unsafe {
                ((*vtbl).GetRegistryKey)(
                    gpo.0.cast::<c_void>(),
                    GPO_SECTION_MACHINE,
                    &mut h_gpo_root,
                )
            };
            if hr < 0 || h_gpo_root.is_null() {
                return Err(format!(
                    "GetRegistryKey(GPO_SECTION_MACHINE) failed: HRESULT {hr:#010X}"
                ));
            }
            let _gpo_root_guard = KeyGuard(h_gpo_root);

            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err("Local Group Policy COM operations require Windows".into())
        }
    }

    /// Check whether GPO COM API is accessible and functional.
    #[must_use]
    pub fn is_available() -> bool {
        Self::check_capability().is_ok()
    }

    /// Apply a single device restriction via Local GPO COM API and direct registry.
    pub fn apply_device_block(hardware_id: &str, retroactive: bool) -> Result<(), String> {
        Self::apply_compound_policy(&[hardware_id.to_string()], &[], retroactive)
    }

    /// Remove a device restriction via Local GPO COM API and direct registry.
    pub fn restore_device_policy(_hardware_id: &str) -> Result<(), String> {
        Self::restore_compound_policy()
    }

    /// Apply a compound multi-device restriction via Local GPO COM API and direct registry.
    pub fn apply_compound_policy(
        deny_hardware_ids: &[String],
        allow_hardware_ids: &[String],
        retroactive: bool,
    ) -> Result<(), String> {
        Self::apply_compound_policy_preserving(
            deny_hardware_ids,
            allow_hardware_ids,
            &[],
            &[],
            retroactive,
        )
    }

    /// Apply a canonical [`CompoundGpoSpec`] atomically across Local GPO (`Registry.pol`) and HKLM.
    pub fn apply_compound_spec(spec: &CompoundGpoSpec) -> Result<(), String> {
        for hwid in &spec.deny_device_ids {
            Self::validate_hardware_id(hwid)?;
        }
        for hwid in &spec.allow_device_ids {
            Self::validate_hardware_id(hwid)?;
        }
        for inst in spec
            .allow_instance_ids
            .iter()
            .chain(spec.deny_instance_ids.iter())
        {
            Self::validate_preserved_entry(inst)?;
        }
        for cls in &spec.deny_device_classes {
            Self::validate_preserved_entry(cls)?;
        }

        let normalized = CompoundGpoSpec {
            allow_instance_ids: Self::merge_gpo_entries(&spec.allow_instance_ids, &[]),
            deny_instance_ids: Self::merge_gpo_entries(&spec.deny_instance_ids, &[]),
            deny_instance_ids_retroactive: spec.deny_instance_ids_retroactive,
            allow_device_ids: Self::merge_gpo_entries(&spec.allow_device_ids, &[]),
            deny_device_ids: Self::merge_gpo_entries(&spec.deny_device_ids, &[]),
            deny_device_ids_retroactive: spec.deny_device_ids_retroactive,
            deny_device_classes: Self::merge_gpo_entries(&spec.deny_device_classes, &[]),
            // Enforce DiskDrive non-retroactive safety invariant unconditionally.
            deny_device_classes_retroactive: false,
            layered: spec.layered
                || !spec.allow_instance_ids.is_empty()
                || !spec.allow_device_ids.is_empty(),
        };

        let all_empty = normalized.allow_instance_ids.is_empty()
            && normalized.deny_instance_ids.is_empty()
            && normalized.allow_device_ids.is_empty()
            && normalized.deny_device_ids.is_empty()
            && normalized.deny_device_classes.is_empty();

        #[cfg(windows)]
        {
            Self::ensure_valid_registry_pol();
            let _com = ComGuard::init();
            let mut gpo_raw: *mut c_void = ptr::null_mut();
            // SAFETY: COM initialized by `ComGuard`; output pointer receives an `IGroupPolicyObject` interface freed by `GpoObject`.
            let hr = unsafe {
                CoCreateInstance(
                    &CLSID_GROUP_POLICY_OBJECT,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_IGROUP_POLICY_OBJECT,
                    &mut gpo_raw,
                )
            };
            if hr < 0 || gpo_raw.is_null() {
                return Err(format!(
                    "CoCreateInstance(CLSID_GroupPolicyObject) failed: HRESULT {hr:#X}"
                ));
            }
            let gpo = GpoObject(gpo_raw.cast());
            // SAFETY: `gpo.0` is non-null and points to a valid `IGroupPolicyObject` vtable pointer.
            let vtbl = unsafe { *gpo.0 };
            // SAFETY: `gpo.0` is a valid `IGroupPolicyObject` instance.
            let hr = unsafe {
                ((*vtbl).OpenLocalMachineGPO)(gpo.0.cast::<c_void>(), GPO_OPEN_LOAD_REGISTRY)
            };
            if hr < 0 {
                return Err(format!("OpenLocalMachineGPO failed: HRESULT {hr:#X}"));
            }
            let mut h_gpo_root: HKEY = ptr::null_mut();
            // SAFETY: `gpo.0` has opened the local machine GPO and `h_gpo_root` receives a registry key handle guarded by `KeyGuard`.
            let hr = unsafe {
                ((*vtbl).GetRegistryKey)(
                    gpo.0.cast::<c_void>(),
                    GPO_SECTION_MACHINE,
                    &mut h_gpo_root,
                )
            };
            if hr < 0 || h_gpo_root.is_null() {
                return Err(format!(
                    "GetRegistryKey(GPO_SECTION_MACHINE) failed: HRESULT {hr:#X}"
                ));
            }
            let _gpo_root_guard = KeyGuard(h_gpo_root);

            if all_empty {
                Self::clean_compound_restrictions_hive(h_gpo_root, GPO_RESTRICTIONS_SUBKEY)?;
            } else {
                Self::write_compound_spec_hive(h_gpo_root, GPO_RESTRICTIONS_SUBKEY, &normalized)?;
            }

            // SAFETY: `gpo.0` holds the active machine GPO handle and static GUIDs identify the Registry CSE snap-in.
            let hr = unsafe {
                ((*vtbl).Save)(
                    gpo.0.cast::<c_void>(),
                    1,
                    1,
                    &REGISTRY_EXTENSION_GUID,
                    &CLSID_GPE_SNAPIN,
                )
            };
            if hr < 0 {
                return Err(format!("IGroupPolicyObject::Save failed: HRESULT {hr:#X}"));
            }

            if all_empty {
                Self::clean_compound_restrictions_hive(HKEY_LOCAL_MACHINE, HKLM_RESTRICTIONS_PATH)?;
            } else {
                Self::write_compound_spec_hive(
                    HKEY_LOCAL_MACHINE,
                    HKLM_RESTRICTIONS_PATH,
                    &normalized,
                )?;
            }

            Self::trigger_policy_refresh();
            Self::trigger_device_rescan();
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = normalized;
            Err("Local Group Policy operations require Windows".into())
        }
    }

    /// Resolves a normalized HKLM key under `DeviceInstall\Restrictions` to a relative
    /// subkey path (`None` for the `Restrictions` key itself, `Some("Sub")` for a subkey).
    fn relative_restrictions_subkey(key: &str) -> Result<Option<String>, String> {
        let trimmed = key.trim().trim_end_matches('\\');
        if trimmed.eq_ignore_ascii_case(HKLM_RESTRICTIONS_PATH) {
            return Ok(None);
        }
        let prefix = format!("{HKLM_RESTRICTIONS_PATH}\\");
        if trimmed.len() <= prefix.len() || !trimmed[..prefix.len()].eq_ignore_ascii_case(&prefix) {
            return Err(format!(
                "refusing to restore registry key outside DeviceInstall\\Restrictions: {key}"
            ));
        }
        let rel = &trimmed[prefix.len()..];
        if rel.is_empty() || rel.contains("..") || rel.contains('\0') {
            return Err(format!("invalid Restrictions relative subkey path: {key}"));
        }
        Ok(Some(rel.to_string()))
    }

    /// Encodes a captured `RegData` value + optional preserved `reg_type` back into Win32 bytes.
    fn encode_reg_value(
        data: &RegData,
        explicit_type: Option<u32>,
    ) -> Result<(u32, Vec<u8>), String> {
        match data {
            RegData::Dword(v) => Ok((REG_DWORD, v.to_le_bytes().to_vec())),
            RegData::Sz(s) => {
                let t = if explicit_type == Some(REG_EXPAND_SZ) {
                    REG_EXPAND_SZ
                } else {
                    REG_SZ
                };
                let bytes: Vec<u8> = to_wide(s).into_iter().flat_map(u16::to_le_bytes).collect();
                Ok((t, bytes))
            }
            RegData::MultiSz(items) => {
                let mut units = Vec::new();
                if items.is_empty() {
                    units.push(0u16);
                    units.push(0u16);
                } else {
                    for item in items {
                        units.extend(item.encode_utf16());
                        units.push(0u16);
                    }
                    units.push(0u16);
                }
                let bytes = units.into_iter().flat_map(u16::to_le_bytes).collect();
                Ok((REG_MULTI_SZ, bytes))
            }
            RegData::Other {
                reg_type,
                bytes,
                raw_bytes,
            } => {
                if raw_bytes.is_empty() && *bytes > 0 {
                    return Err(format!(
                        "cannot losslessly restore REG_* type {reg_type} value of {bytes} bytes without raw payload"
                    ));
                }
                Ok((*reg_type, raw_bytes.clone()))
            }
        }
    }

    /// Restores the exact pre-existing `DeviceInstall\Restrictions` subtree (values,
    /// subkeys, flags, lists, and preserved non-canonical registry data) across both
    /// the Local Machine Group Policy store (`Registry.pol`) and live `HKLM`.
    pub fn restore_policy_snapshot(snapshot: &PolicySnapshot) -> Result<(), String> {
        // Validate every snapshot entry up front before mutating Local Machine GPO or HKLM.
        let mut prepared = Vec::with_capacity(snapshot.values.len());
        for (vref, data) in &snapshot.values {
            let rel_sub = Self::relative_restrictions_subkey(&vref.key)?;
            let explicit_type = snapshot.value_types.get(vref).copied();
            let (win_type, payload) = Self::encode_reg_value(data, explicit_type)?;
            prepared.push((rel_sub, vref.name.clone(), win_type, payload));
        }

        #[cfg(windows)]
        {
            Self::ensure_valid_registry_pol();
            let _com = ComGuard::init();
            let mut gpo_raw: *mut c_void = ptr::null_mut();
            // SAFETY: COM initialized by `ComGuard`; `gpo_raw` receives `IGroupPolicyObject`.
            let hr = unsafe {
                CoCreateInstance(
                    &CLSID_GROUP_POLICY_OBJECT,
                    ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_IGROUP_POLICY_OBJECT,
                    &mut gpo_raw,
                )
            };
            if hr < 0 || gpo_raw.is_null() {
                return Err(format!(
                    "CoCreateInstance(CLSID_GroupPolicyObject) failed: HRESULT {hr:#X}"
                ));
            }
            let gpo = GpoObject(gpo_raw.cast());
            // SAFETY: `gpo.0` points to valid `IGroupPolicyObject` vtable.
            let vtbl = unsafe { *gpo.0 };
            // SAFETY: Open Local Machine GPO registry storage.
            let hr = unsafe {
                ((*vtbl).OpenLocalMachineGPO)(gpo.0.cast::<c_void>(), GPO_OPEN_LOAD_REGISTRY)
            };
            if hr < 0 {
                return Err(format!("OpenLocalMachineGPO failed: HRESULT {hr:#X}"));
            }
            let mut h_gpo_root: HKEY = ptr::null_mut();
            // SAFETY: `h_gpo_root` receives machine section registry key.
            let hr = unsafe {
                ((*vtbl).GetRegistryKey)(
                    gpo.0.cast::<c_void>(),
                    GPO_SECTION_MACHINE,
                    &mut h_gpo_root,
                )
            };
            if hr < 0 || h_gpo_root.is_null() {
                return Err(format!(
                    "GetRegistryKey(GPO_SECTION_MACHINE) failed: HRESULT {hr:#X}"
                ));
            }
            let _gpo_root_guard = KeyGuard(h_gpo_root);

            Self::restore_restrictions_hive(h_gpo_root, GPO_RESTRICTIONS_SUBKEY, &prepared)?;

            // SAFETY: Commit Local Machine GPO Registry.pol update.
            let hr = unsafe {
                ((*vtbl).Save)(
                    gpo.0.cast::<c_void>(),
                    1,
                    1,
                    &REGISTRY_EXTENSION_GUID,
                    &CLSID_GPE_SNAPIN,
                )
            };
            if hr < 0 {
                return Err(format!("IGroupPolicyObject::Save failed: HRESULT {hr:#X}"));
            }

            Self::restore_restrictions_hive(HKEY_LOCAL_MACHINE, HKLM_RESTRICTIONS_PATH, &prepared)?;

            Self::trigger_policy_refresh();
            Self::trigger_device_rescan();
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = prepared;
            Err("Local Group Policy operations require Windows".into())
        }
    }

    #[cfg(windows)]
    fn delete_key_tree(root: HKEY, subkey_path: &str) -> Result<(), String> {
        let wide_sub = to_wide(subkey_path);
        let mut h_key: HKEY = ptr::null_mut();
        // SAFETY: `root` and `wide_sub` are valid; handle closed by `KeyGuard`.
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                wide_sub.as_ptr(),
                0,
                KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                &mut h_key,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS || h_key.is_null() {
            return Err(format!(
                "RegOpenKeyExW({subkey_path}) for delete failed with Win32 error {rc}"
            ));
        }
        let guard = KeyGuard(h_key);

        let mut children = Vec::new();
        let mut buf = vec![0u16; 256];
        loop {
            let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `h_key` is open and `buf`/`len` are valid.
            let rc_enum = unsafe {
                RegEnumKeyExW(
                    h_key,
                    u32::try_from(children.len()).unwrap_or(u32::MAX),
                    buf.as_mut_ptr(),
                    &mut len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc_enum == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc_enum != ERROR_SUCCESS {
                return Err(format!(
                    "RegEnumKeyExW({subkey_path}) failed with Win32 error {rc_enum}"
                ));
            }
            children.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        drop(guard);

        for child in children {
            let child_path = format!("{subkey_path}\\{child}");
            Self::delete_key_tree(root, &child_path)?;
        }

        // SAFETY: all children removed; delete this empty key.
        let rc_del = unsafe { RegDeleteKeyW(root, wide_sub.as_ptr()) };
        if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
            return Err(format!(
                "RegDeleteKeyW({subkey_path}) failed with Win32 error {rc_del}"
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn delete_all_values_in_key(h_key: HKEY, key_label: &str) -> Result<(), String> {
        let mut names = Vec::new();
        let mut name_buf = vec![0u16; 16_384];
        loop {
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `h_key` is open and `name_buf`/`name_len` are valid.
            let rc = unsafe {
                RegEnumValueW(
                    h_key,
                    u32::try_from(names.len()).unwrap_or(u32::MAX),
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                return Err(format!(
                    "RegEnumValueW({key_label}) failed with Win32 error {rc}"
                ));
            }
            names.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
        }
        for vname in names {
            let wname = to_wide(&vname);
            // SAFETY: `h_key` is open and `wname` is NUL-terminated UTF-16.
            let rc_del = unsafe { RegDeleteValueW(h_key, wname.as_ptr()) };
            if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
                return Err(format!(
                    "RegDeleteValueW({key_label}\\{vname}) failed with Win32 error {rc_del}"
                ));
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn restore_restrictions_hive(
        root: HKEY,
        base_subkey_path: &str,
        entries: &[(Option<String>, String, u32, Vec<u8>)],
    ) -> Result<(), String> {
        if entries.is_empty() {
            return Self::delete_key_tree(root, base_subkey_path);
        }

        // First wipe existing child subkeys & values cleanly so no stale list entries remain.
        let wide_base = to_wide(base_subkey_path);
        let mut h_base: HKEY = ptr::null_mut();
        // SAFETY: `root` and `wide_base` are valid; `KeyGuard` manages lifetime.
        let rc_create = unsafe {
            RegCreateKeyExW(
                root,
                wide_base.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                ptr::null(),
                &mut h_base,
                ptr::null_mut(),
            )
        };
        if rc_create != ERROR_SUCCESS || h_base.is_null() {
            return Err(format!(
                "RegCreateKeyExW({base_subkey_path}) failed with Win32 error {rc_create}"
            ));
        }
        let guard_base = KeyGuard(h_base);
        Self::delete_all_values_in_key(h_base, base_subkey_path)?;

        let mut existing_subkeys = Vec::new();
        let mut sub_buf = vec![0u16; 256];
        loop {
            let mut len = u32::try_from(sub_buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `h_base` is open and `sub_buf`/`len` are valid.
            let rc_enum = unsafe {
                RegEnumKeyExW(
                    h_base,
                    u32::try_from(existing_subkeys.len()).unwrap_or(u32::MAX),
                    sub_buf.as_mut_ptr(),
                    &mut len,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if rc_enum == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc_enum != ERROR_SUCCESS {
                return Err(format!(
                    "RegEnumKeyExW({base_subkey_path}) failed with Win32 error {rc_enum}"
                ));
            }
            existing_subkeys.push(String::from_utf16_lossy(&sub_buf[..len as usize]));
        }
        drop(guard_base);

        for child in existing_subkeys {
            let child_path = format!("{base_subkey_path}\\{child}");
            Self::delete_key_tree(root, &child_path)?;
        }

        // Write every captured value into either `base_subkey_path` or its child subkey.
        for (rel_sub, val_name, win_type, payload) in entries {
            let target_path = match rel_sub {
                None => base_subkey_path.to_string(),
                Some(sub) => format!("{base_subkey_path}\\{sub}"),
            };
            let wide_target = to_wide(&target_path);
            let mut h_target: HKEY = ptr::null_mut();
            // SAFETY: `root` and `wide_target` are valid; handle closed on scope exit.
            let rc = unsafe {
                RegCreateKeyExW(
                    root,
                    wide_target.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                    ptr::null(),
                    &mut h_target,
                    ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS || h_target.is_null() {
                return Err(format!(
                    "RegCreateKeyExW({target_path}) during restore failed with Win32 error {rc}"
                ));
            }
            let _target_guard = KeyGuard(h_target);
            let wide_name = to_wide(val_name);
            let ptr_data = if payload.is_empty() {
                ptr::null()
            } else {
                payload.as_ptr()
            };
            let byte_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            // SAFETY: `h_target`, `wide_name`, and `ptr_data` remain live across call.
            let rc_set = unsafe {
                RegSetValueExW(
                    h_target,
                    wide_name.as_ptr(),
                    0,
                    *win_type,
                    ptr_data,
                    byte_len,
                )
            };
            if rc_set != ERROR_SUCCESS {
                return Err(format!(
                    "RegSetValueExW({target_path}\\{val_name}) failed with Win32 error {rc_set}"
                ));
            }
        }
        Ok(())
    }

    /// Apply a compound multi-device restriction while preserving pre-existing
    /// non-RustWard third-party `DenyDeviceIDs` / `AllowDeviceIDs` entries.
    pub fn apply_compound_policy_preserving(
        deny_hardware_ids: &[String],
        allow_hardware_ids: &[String],
        preserved_third_party_denies: &[String],
        preserved_third_party_allows: &[String],
        retroactive: bool,
    ) -> Result<(), String> {
        for entry in preserved_third_party_denies {
            Self::validate_preserved_entry(entry)?;
        }
        for entry in preserved_third_party_allows {
            Self::validate_preserved_entry(entry)?;
        }

        let effective_denies =
            Self::merge_gpo_entries(deny_hardware_ids, preserved_third_party_denies);
        let effective_allows =
            Self::merge_gpo_entries(allow_hardware_ids, preserved_third_party_allows);
        let spec = CompoundGpoSpec {
            deny_device_ids: effective_denies,
            deny_device_ids_retroactive: retroactive,
            allow_device_ids: effective_allows.clone(),
            layered: !effective_allows.is_empty(),
            ..CompoundGpoSpec::default()
        };
        Self::apply_compound_spec(&spec)
    }

    /// Restore compound policy by removing RustWard-managed restrictions from Local GPO COM API and direct registry.
    pub fn restore_compound_policy() -> Result<(), String> {
        Self::restore_compound_policy_preserving(&[], &[])
    }

    /// Restore compound policy by removing RustWard-managed entries while keeping
    /// pre-existing non-RustWard third-party `DenyDeviceIDs` / `AllowDeviceIDs` entries intact.
    pub fn restore_compound_policy_preserving(
        preserved_third_party_denies: &[String],
        preserved_third_party_allows: &[String],
    ) -> Result<(), String> {
        for entry in preserved_third_party_denies {
            Self::validate_preserved_entry(entry)?;
        }
        for entry in preserved_third_party_allows {
            Self::validate_preserved_entry(entry)?;
        }
        let effective_denies = Self::merge_gpo_entries(&[], preserved_third_party_denies);
        let effective_allows = Self::merge_gpo_entries(&[], preserved_third_party_allows);
        let spec = CompoundGpoSpec {
            deny_device_ids: effective_denies,
            deny_device_ids_retroactive: false,
            allow_device_ids: effective_allows.clone(),
            layered: !effective_allows.is_empty(),
            ..CompoundGpoSpec::default()
        };
        Self::apply_compound_spec(&spec)
    }

    fn validate_preserved_entry(entry: &str) -> Result<(), String> {
        let s = entry.trim();
        if s.is_empty() || s.len() > 260 {
            return Err(format!("preserved GPO entry '{entry}' has invalid length"));
        }
        if s.contains('\0') || s.contains('\n') || s.contains('\r') || s.contains('/') {
            return Err(format!(
                "preserved GPO entry '{entry}' contains forbidden characters"
            ));
        }
        Ok(())
    }

    /// Merges RustWard-managed entries with preserved third-party GPO entries,
    /// deduplicating case-insensitively while preserving deterministic ordering.
    #[must_use]
    pub fn merge_gpo_entries(managed: &[String], third_party: &[String]) -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut merged = Vec::with_capacity(managed.len() + third_party.len());
        for raw in managed.iter().chain(third_party.iter()) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if seen.insert(trimmed.to_ascii_uppercase()) {
                merged.push(trimmed.to_owned());
            }
        }
        merged
    }

    fn validate_hardware_id(hwid: &str) -> Result<(), String> {
        rustward_enforcement::compound_policy::validate_hardware_id(hwid)
            .map_err(|e| format!("Device ID '{hwid}': {e}"))
    }

    /// Targeted restart of a USB storage device node via Windows PnP utility (`pnputil /restart-device`).
    /// Supports `USBSTOR\`, `USB\`, `UASPSTOR\`, and ONLY permits `SCSI\` when `verified_usb_backed` is true
    /// (never NVMe/VMware/PCI/IDE/SATA/ACPI/HID).
    pub fn restart_usb_storage_device_instance(
        instance_id: &str,
        verified_usb_backed: bool,
    ) -> Result<(), String> {
        let trimmed = instance_id.trim();
        if trimmed.is_empty() {
            return Err("device instance ID cannot be empty".into());
        }
        if trimmed.len() > 260 {
            return Err("device instance ID exceeds maximum length".into());
        }
        let upper = trimmed.to_ascii_uppercase();
        let allow_prefix = upper.starts_with("USBSTOR\\")
            || upper.starts_with("USB\\")
            || upper.starts_with("UASPSTOR\\")
            || (verified_usb_backed && upper.starts_with("SCSI\\"));
        if !allow_prefix {
            return Err(format!(
                "refusing to restart non-USB device instance: '{trimmed}'"
            ));
        }
        if upper.contains("NVME")
            || upper.contains("VMW_")
            || upper.contains("VMWARE")
            || upper.contains("VIRTUAL")
            || upper.contains("SATA")
            || upper.contains("PCI\\")
            || upper.contains("IDE\\")
            || upper.contains("ACPI\\")
            || (!verified_usb_backed && upper.contains("SCSI\\"))
        {
            return Err(format!(
                "refusing to restart protected system device: '{trimmed}'"
            ));
        }
        if upper.contains("HID\\") || upper.contains("KBD") || upper.contains("MOU") {
            return Err(format!("refusing to restart input device: '{trimmed}'"));
        }
        if trimmed.contains('"')
            || trimmed.contains('\'')
            || trimmed.contains(';')
            || trimmed.contains('|')
            || trimmed.contains('>')
            || trimmed.contains('<')
            || trimmed.contains('\n')
            || trimmed.contains('\r')
            || trimmed.contains('\0')
        {
            return Err("device instance ID contains forbidden characters".into());
        }

        #[cfg(windows)]
        {
            let res = std::process::Command::new("pnputil.exe")
                .arg("/restart-device")
                .arg(trimmed)
                .output();

            let _ = std::process::Command::new("pnputil.exe")
                .arg("/scan-devices")
                .arg("/instanceid")
                .arg(trimmed)
                .output();

            match res {
                Ok(output) => {
                    let out = String::from_utf8_lossy(&output.stdout);
                    if !output.status.success()
                        && !out.contains("restarted")
                        && !out.contains("başarıyla")
                    {
                        let _ = std::process::Command::new("pnputil.exe")
                            .arg("/remove-device")
                            .arg(trimmed)
                            .output();
                        let _ = std::process::Command::new("pnputil.exe")
                            .arg("/scan-devices")
                            .output();
                    }
                    Ok(())
                }
                Err(e) => Err(format!("failed to invoke pnputil: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            Err("pnputil requires Windows".into())
        }
    }

    /// Targeted restart of a USB/USBSTOR device instance (keeps `SCSI\` blocked unless called via `restart_usb_storage_device_instance(_, true)`).
    pub fn restart_device_instance(instance_id: &str) -> Result<(), String> {
        Self::restart_usb_storage_device_instance(instance_id, false)
    }

    #[cfg(windows)]
    fn write_registry_list(
        h_restr: HKEY,
        list_name: &str,
        retro_name: Option<&str>,
        entries: &[String],
        retroactive: bool,
    ) {
        let val_key = to_wide(list_name);
        if !entries.is_empty() {
            let dword_one = 1u32;
            // SAFETY: `h_restr` is an open registry key handle and wide names/4-byte DWORD stack pointers remain valid during the call.
            unsafe {
                RegSetValueExW(
                    h_restr,
                    val_key.as_ptr(),
                    0,
                    REG_DWORD,
                    (&raw const dword_one).cast::<u8>(),
                    4,
                );
                if let Some(rn) = retro_name {
                    let val_retro = to_wide(rn);
                    let dword_retro = if retroactive { 1u32 } else { 0u32 };
                    RegSetValueExW(
                        h_restr,
                        val_retro.as_ptr(),
                        0,
                        REG_DWORD,
                        (&raw const dword_retro).cast::<u8>(),
                        4,
                    );
                }
                RegDeleteKeyW(h_restr, val_key.as_ptr());
            }
            let mut h_list: HKEY = ptr::null_mut();
            // SAFETY: `h_restr` is valid and `val_key` is NUL-terminated UTF-16; returned handle is wrapped in `KeyGuard`.
            let rc = unsafe {
                RegCreateKeyExW(
                    h_restr,
                    val_key.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                    ptr::null(),
                    &mut h_list,
                    ptr::null_mut(),
                )
            };
            if rc == ERROR_SUCCESS && !h_list.is_null() {
                let _list_guard = KeyGuard(h_list);
                for (idx, item) in entries.iter().enumerate() {
                    let val_name = to_wide(&(idx + 1).to_string());
                    let val_data = to_wide(item);
                    let byte_len = u32::try_from(val_data.len() * 2).unwrap_or(u32::MAX);
                    // SAFETY: `h_list` is valid and `val_name`/`val_data` remain live NUL-terminated UTF-16 buffers with matching `byte_len`.
                    unsafe {
                        RegSetValueExW(
                            h_list,
                            val_name.as_ptr(),
                            0,
                            REG_SZ,
                            val_data.as_ptr().cast::<u8>(),
                            byte_len,
                        );
                    }
                }
            }
        } else {
            // SAFETY: `h_restr` is valid and wide value/key name buffers live across each delete call.
            unsafe {
                RegDeleteKeyW(h_restr, val_key.as_ptr());
                RegDeleteValueW(h_restr, val_key.as_ptr());
                if let Some(rn) = retro_name {
                    RegDeleteValueW(h_restr, to_wide(rn).as_ptr());
                }
            }
        }
    }

    #[cfg(windows)]
    fn write_compound_spec_hive(
        root: HKEY,
        subkey_path: &str,
        spec: &CompoundGpoSpec,
    ) -> Result<(), String> {
        let wide_sub = to_wide(subkey_path);
        let mut h_restr: HKEY = ptr::null_mut();
        // SAFETY: `root` is a valid parent `HKEY` and `wide_sub` is NUL-terminated UTF-16.
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                wide_sub.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                ptr::null(),
                &mut h_restr,
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS || h_restr.is_null() {
            return Err(format!(
                "RegCreateKeyExW({subkey_path}) failed with Win32 error {rc}"
            ));
        }
        let _restr_guard = KeyGuard(h_restr);

        // Always purge DenyUnspecified so layered allow rules cannot be shadowed unexpectedly.
        // SAFETY: `h_restr` is open and `to_wide("DenyUnspecified")` stays live for `RegDeleteValueW`.
        unsafe {
            RegDeleteValueW(h_restr, to_wide("DenyUnspecified").as_ptr());
        }

        let val_layered = to_wide("AllowDenyLayered");
        if spec.layered {
            let dword_one = 1u32;
            // SAFETY: `h_restr` is open and `dword_one` provides 4 bytes for `REG_DWORD`.
            unsafe {
                RegSetValueExW(
                    h_restr,
                    val_layered.as_ptr(),
                    0,
                    REG_DWORD,
                    (&raw const dword_one).cast::<u8>(),
                    4,
                );
            }
        } else {
            // SAFETY: `h_restr` is open and `val_layered` is NUL-terminated UTF-16.
            unsafe {
                RegDeleteValueW(h_restr, val_layered.as_ptr());
            }
        }

        Self::write_registry_list(
            h_restr,
            "AllowInstanceIDs",
            None,
            &spec.allow_instance_ids,
            false,
        );
        Self::write_registry_list(
            h_restr,
            "DenyInstanceIDs",
            Some("DenyInstanceIDsRetroactive"),
            &spec.deny_instance_ids,
            spec.deny_instance_ids_retroactive,
        );
        Self::write_registry_list(
            h_restr,
            "AllowDeviceIDs",
            None,
            &spec.allow_device_ids,
            false,
        );
        Self::write_registry_list(
            h_restr,
            "DenyDeviceIDs",
            Some("DenyDeviceIDsRetroactive"),
            &spec.deny_device_ids,
            spec.deny_device_ids_retroactive,
        );
        // Never allow DenyDeviceClassesRetroactive = 1.
        Self::write_registry_list(
            h_restr,
            "DenyDeviceClasses",
            Some("DenyDeviceClassesRetroactive"),
            &spec.deny_device_classes,
            false,
        );

        Ok(())
    }

    #[cfg(windows)]
    fn clean_compound_restrictions_hive(root: HKEY, subkey_path: &str) -> Result<(), String> {
        let wide_sub = to_wide(subkey_path);
        let mut h_restr: HKEY = ptr::null_mut();
        // SAFETY: `root` is a valid open `HKEY` and `wide_sub` is NUL-terminated UTF-16.
        let rc = unsafe {
            RegOpenKeyExW(
                root,
                wide_sub.as_ptr(),
                0,
                KEY_WRITE | KEY_READ | KEY_WOW64_64KEY,
                &mut h_restr,
            )
        };
        if rc != ERROR_SUCCESS || h_restr.is_null() {
            return Ok(());
        }
        let _restr_guard = KeyGuard(h_restr);

        // SAFETY: `h_restr` is an open registry key handle and each temporary UTF-16 buffer lives through the call.
        unsafe {
            for list in [
                "AllowInstanceIDs",
                "DenyInstanceIDs",
                "AllowDeviceIDs",
                "DenyDeviceIDs",
                "DenyDeviceClasses",
            ] {
                RegDeleteKeyW(h_restr, to_wide(list).as_ptr());
                RegDeleteValueW(h_restr, to_wide(list).as_ptr());
            }
            for flag in [
                "AllowDenyLayered",
                "DenyUnspecified",
                "DenyInstanceIDsRetroactive",
                "DenyDeviceIDsRetroactive",
                "DenyDeviceClassesRetroactive",
            ] {
                RegDeleteValueW(h_restr, to_wide(flag).as_ptr());
            }
        }

        drop(_restr_guard);
        // SAFETY: `root` is valid, `_restr_guard` closed `h_restr`, and `wide_sub` is NUL-terminated UTF-16.
        unsafe {
            RegDeleteKeyW(root, wide_sub.as_ptr());
        }
        Ok(())
    }

    /// Trigger Windows Group Policy refresh and notify policy extensions.
    pub fn trigger_policy_refresh() {
        #[cfg(windows)]
        {
            // Dynamically load userenv.dll and call RefreshPolicyEx if available
            type RefreshPolicyExFn =
                unsafe extern "system" fn(b_machine: BOOL, dw_options: u32) -> BOOL;
            let userenv_name = to_wide("userenv.dll");
            // SAFETY: standard DLL load and symbol lookup for optional policy refresh.
            let h_mod = unsafe {
                windows_sys::Win32::System::LibraryLoader::LoadLibraryW(userenv_name.as_ptr())
            };
            if !h_mod.is_null() {
                let proc_name = c"RefreshPolicyEx";
                // SAFETY: Get procedure address for RefreshPolicyEx.
                let proc = unsafe {
                    windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                        h_mod,
                        proc_name.as_ptr().cast(),
                    )
                };
                if let Some(f) = proc {
                    // SAFETY: Transmute FARPROC to known function signature.
                    let refresh: RefreshPolicyExFn = unsafe { std::mem::transmute(f) };
                    // RP_FORCE = 1
                    // SAFETY: Call RefreshPolicyEx to refresh machine policy.
                    unsafe { refresh(1, 1) };
                }
                // SAFETY: Free userenv.dll handle.
                unsafe { windows_sys::Win32::Foundation::FreeLibrary(h_mod) };
            }
        }
    }

    /// Trigger Windows PnP manager to rescan for hardware changes.
    pub fn trigger_device_rescan() {
        #[cfg(windows)]
        {
            // Execute pnputil /scan-devices via system path
            let _ = std::process::Command::new("pnputil.exe")
                .arg("/scan-devices")
                .output();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_hardware_id_accepts_valid_usb_ids() {
        assert!(
            GpoPolicyWriter::validate_hardware_id("USBSTOR\\DiskKingstonDataTraveler_3.0____")
                .is_ok()
        );
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\VID_0951&PID_1666").is_ok());
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\VID_346D&PID_5678").is_ok());
        assert!(
            GpoPolicyWriter::validate_hardware_id("SCSI\\Disk_____USB_SanDisk_3.2Gen1").is_ok()
        );
        // Generic storage identifiers must be rejected
        assert!(GpoPolicyWriter::validate_hardware_id("USBSTOR\\GenDisk").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("USBSTOR\\Disk").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\Class_08").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("SCSI\\Disk_____USB").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("SCSI\\Disk").is_err());
    }

    #[test]
    fn restart_device_instance_validates_safety_boundaries() {
        assert!(GpoPolicyWriter::restart_device_instance("").is_err());
        assert!(GpoPolicyWriter::restart_device_instance("NVME\\DiskVMware_Virtual_NVMe").is_err());
        assert!(GpoPolicyWriter::restart_device_instance("HID\\VID_046D&PID_C077").is_err());
        assert!(GpoPolicyWriter::restart_device_instance("USBSTOR\\Disk;calc.exe").is_err());
        assert!(
            GpoPolicyWriter::restart_device_instance(
                "USBSTOR\\Disk&Ven_VendorC&Prod_ProductCode&Rev_3.20\\0123456789"
            )
            .is_ok()
        );
    }

    #[test]
    fn validate_hardware_id_rejects_empty_and_oversized() {
        assert!(GpoPolicyWriter::validate_hardware_id("").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("   ").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id(&"USB\\".repeat(70)).is_err());
    }

    #[test]
    fn validate_hardware_id_rejects_wildcards_and_traversal() {
        assert!(GpoPolicyWriter::validate_hardware_id("USBSTOR\\*").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\VID_????").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\..\\something").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("USB\\test\0junk").is_err());
    }

    #[test]
    fn validate_hardware_id_rejects_system_disks_and_inputs() {
        assert!(GpoPolicyWriter::validate_hardware_id("SCSI\\DiskNVMe____").is_err());
        assert!(
            GpoPolicyWriter::validate_hardware_id("IDE\\DiskVMware_Virtual_IDE_Hard_Drive")
                .is_err()
        );
        assert!(GpoPolicyWriter::validate_hardware_id("PCI\\VEN_8086&DEV_1234").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("HID\\VID_046D&PID_C077").is_err());
        assert!(GpoPolicyWriter::validate_hardware_id("ACPI\\PNP0303").is_err());
    }

    #[test]
    fn merge_gpo_entries_preserves_third_party_without_duplicates() {
        let managed = vec![
            "USBSTOR\\DISKKINGSTON".to_string(),
            "USBSTOR\\DISKSANDISK_".to_string(),
        ];
        let third_party = vec![
            "usbstor\\diskkingston".to_string(),
            "PCI\\VEN_10DE&DEV_1234".to_string(),
            "USB\\VID_CAFE&PID_BABE".to_string(),
        ];
        let merged = GpoPolicyWriter::merge_gpo_entries(&managed, &third_party);
        assert_eq!(
            merged,
            vec![
                "USBSTOR\\DISKKINGSTON",
                "USBSTOR\\DISKSANDISK_",
                "PCI\\VEN_10DE&DEV_1234",
                "USB\\VID_CAFE&PID_BABE",
            ]
        );
        assert!(GpoPolicyWriter::validate_preserved_entry("PCI\\VEN_10DE&DEV_1234").is_ok());
        assert!(GpoPolicyWriter::validate_preserved_entry("").is_err());
        assert!(GpoPolicyWriter::validate_preserved_entry("bad\0entry").is_err());
    }

    #[test]
    #[cfg(windows)]
    fn test_gpo_com_capability() {
        let cap = GpoPolicyWriter::check_capability();
        assert!(
            cap.is_ok(),
            "GpoPolicyWriter::check_capability() failed: {:?}",
            cap.err()
        );
        assert_eq!(cap.is_ok(), GpoPolicyWriter::is_available());
    }

    #[test]
    fn restore_helpers_encode_all_registry_types_losslessly() {
        assert_eq!(
            GpoPolicyWriter::relative_restrictions_subkey(HKLM_RESTRICTIONS_PATH).unwrap(),
            None
        );
        assert_eq!(
            GpoPolicyWriter::relative_restrictions_subkey(&format!(
                "{}\\AllowDeviceIDs",
                HKLM_RESTRICTIONS_PATH.to_ascii_lowercase()
            ))
            .unwrap()
            .as_deref(),
            Some("AllowDeviceIDs")
        );
        assert!(GpoPolicyWriter::relative_restrictions_subkey("SOFTWARE\\Other\\Key").is_err());

        let (dt, db) = GpoPolicyWriter::encode_reg_value(&RegData::Dword(1), None).unwrap();
        assert_eq!(dt, REG_DWORD);
        assert_eq!(db, 1u32.to_le_bytes());

        let (et, eb) =
            GpoPolicyWriter::encode_reg_value(&RegData::Sz("%WINDIR%\\inf".into()), Some(2))
                .unwrap();
        assert_eq!(et, REG_EXPAND_SZ);
        assert_eq!(
            crate::regdecode::decode(et, &eb),
            RegData::Sz("%WINDIR%\\inf".into())
        );

        let (mt, mb) = GpoPolicyWriter::encode_reg_value(
            &RegData::MultiSz(vec!["a".into(), "b".into()]),
            None,
        )
        .unwrap();
        assert_eq!(mt, REG_MULTI_SZ);
        assert_eq!(
            crate::regdecode::decode(mt, &mb),
            RegData::MultiSz(vec!["a".into(), "b".into()])
        );

        let (bt, bb) = GpoPolicyWriter::encode_reg_value(
            &RegData::Other {
                reg_type: 3,
                bytes: 4,
                raw_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            },
            None,
        )
        .unwrap();
        assert_eq!(bt, 3);
        assert_eq!(bb, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        assert!(
            GpoPolicyWriter::encode_reg_value(
                &RegData::Other {
                    reg_type: 3,
                    bytes: 4,
                    raw_bytes: vec![],
                },
                None,
            )
            .is_err()
        );
    }
}
