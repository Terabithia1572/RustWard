//! Official Windows Local Group Policy COM API (`IGroupPolicyObject`) adapter.
//!
//! Provides transactional application and removal of Windows Device Installation
//! Restrictions for authorized USB storage devices.
//!
//! COM Interface: `IGroupPolicyObject` (gpedit.dll)
//! Section: `GPO_SECTION_MACHINE`
//! CSE Extension: `REGISTRY_EXTENSION_GUID` ({35378EAC-683A-11D2-A89A-00C04FBBCFA2})
//! Snap-in: `CLSID_GPESnapIn` ({0F6B957E-509E-11D1-A7CC-0000F87571E3})

// Lint only: on non-Windows hosts (type-check builds) the Windows-only code
// paths are compiled out, which leaves these items unused.
#![cfg_attr(not(windows), allow(unused_imports, unused_variables))]

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryInfoKeyW, RegSetValueExW,
};
use windows_sys::core::GUID;

#[allow(clippy::upper_case_acronyms)]
type BOOL = i32;
#[allow(clippy::upper_case_acronyms)]
type HRESULT = i32;
const S_OK: HRESULT = 0;
const S_FALSE: HRESULT = 1;

use crate::regdecode::to_wide;
use rustward_enforcement::policy_transaction::{
    FlagName, ListName, ListState, MAX_LIST_ENTRIES, MAX_VALUE_BYTES, PlannedEdit,
    RESTRICTIONS_KEY, RegValue, RestrictionsSnapshot, TransactionFailure, TransactionReport,
    WriteOp, differences, plan_restore_exact,
};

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

/// The effective policy key, read-only (`HKLM\\SOFTWARE\\Policies\\…`).
const HKLM_RESTRICTIONS_PATH: &str =
    "SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceInstall\\Restrictions";
/// Path of the local machine policy file.
const REGISTRY_POL_PATH: &str = r"C:\Windows\System32\GroupPolicy\Machine\Registry.pol";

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

/// GPO policy writer adapter for Windows Device Installation Restrictions.
#[derive(Debug, Default, Clone, Copy)]
pub struct GpoPolicyWriter;

impl GpoPolicyWriter {
    /// Checks that the machine policy file, when present, starts with the
    /// `PReg` signature. **Read-only.** RustWard never repairs or rewrites
    /// this file: it holds every local machine policy, not only RustWard's,
    /// so overwriting it would silently discard an administrator's other
    /// settings. An invalid file is reported and left untouched.
    #[cfg(windows)]
    fn registry_pol_problem() -> Option<String> {
        let pol_path = REGISTRY_POL_PATH;
        match std::fs::read(pol_path) {
            Ok(b) if !b.is_empty() && !b.starts_with(b"PReg") => Some(format!(
                "the local machine policy file ({pol_path}) is not a valid policy file; RustWard did not modify it. Back it up and repair it (for example by re-saving a setting in gpedit.msc) before applying a policy"
            )),
            // Missing or empty: Windows creates it on the first save.
            _ => None,
        }
    }

    /// Comprehensive check of the Local GPO COM API capability and policy-store access.
    pub fn check_capability() -> Result<(), String> {
        #[cfg(windows)]
        {
            if let Some(problem) = Self::registry_pol_problem() {
                return Err(problem);
            }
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

    /// Targeted restart of a specific device node via Windows PnP utility (`pnputil /restart-device`).
    ///
    /// Used when a previously restricted device (in PnP Code 28) is newly allowed,
    /// waking up the device node and instructing Windows SetupAPI to load drivers and mount volumes.
    pub fn restart_device_instance(instance_id: &str) -> Result<(), String> {
        let trimmed = instance_id.trim();
        if trimmed.is_empty() {
            return Err("device instance ID cannot be empty".into());
        }
        if trimmed.len() > 260 {
            return Err("device instance ID exceeds maximum length".into());
        }
        // Strict safety boundary: only allow USB or USBSTOR instance IDs
        let upper = trimmed.to_ascii_uppercase();
        if !upper.starts_with("USBSTOR\\") && !upper.starts_with("USB\\") {
            return Err(format!(
                "refusing to restart non-USB device instance: '{trimmed}'"
            ));
        }
        if upper.contains("NVME")
            || upper.contains("VMW_")
            || upper.contains("PCI\\")
            || upper.contains("SCSI\\")
            || upper.contains("IDE\\")
            || upper.contains("ACPI\\")
        {
            return Err(format!(
                "refusing to restart protected system device: '{trimmed}'"
            ));
        }
        if upper.contains("HID\\") || upper.contains("KBD") || upper.contains("MOU") {
            return Err(format!("refusing to restart input device: '{trimmed}'"));
        }
        // Reject quotes, shell meta-characters, control characters, or newlines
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
            let res = std::process::Command::new(pnputil_path())
                .arg("/restart-device")
                .arg(trimmed)
                .output();

            let _ = std::process::Command::new(pnputil_path())
                .arg("/scan-devices")
                .arg("/instanceid")
                .arg(trimmed)
                .output();

            match res {
                Ok(output) => {
                    let out = String::from_utf8_lossy(&output.stdout);
                    // 0 = restarted; 3010 = restarted, reboot needed.
                    if output.status.success()
                        || output.status.code() == Some(3010)
                        || out.contains("restarted")
                        || out.contains("başarıyla")
                    {
                        Ok(())
                    } else {
                        // No fallback: removing the device node is a larger
                        // change than the administrator asked for. Report
                        // the failure so they can reconnect the device.
                        Err(format!(
                            "Windows could not restart the device (pnputil exit code {}); disconnect and reconnect it",
                            output
                                .status
                                .code()
                                .map_or_else(|| "unknown".to_owned(), |c| c.to_string())
                        ))
                    }
                }
                Err(e) => Err(format!("failed to invoke pnputil: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            Err("pnputil requires Windows".into())
        }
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
            let _ = std::process::Command::new(pnputil_path())
                .arg("/scan-devices")
                .output();
        }
    }
}

/// One Local Group Policy edit session: the machine section of the local
/// policy object, loaded for editing. Nothing reaches `Registry.pol` until
/// [`GpoSession::save`]; dropping the session without saving discards every
/// change made through it.
#[cfg(windows)]
struct GpoSession {
    // Drop order: the key first, then the object, then COM.
    root: KeyGuard,
    gpo: GpoObject,
    _com: ComGuard,
}

#[cfg(windows)]
impl GpoSession {
    fn open() -> Result<Self, String> {
        let com = ComGuard::init();
        let mut gpo_raw: *mut c_void = ptr::null_mut();
        // SAFETY: CoCreateInstance with valid CLSID/IID pointers and a valid
        // out-pointer; COM is initialised on this thread by `com`.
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
                "CoCreateInstance(CLSID_GroupPolicyObject) failed: HRESULT {hr:#010X}"
            ));
        }
        let gpo = GpoObject(gpo_raw.cast());
        // SAFETY: `gpo.0` is a valid interface pointer; its first field is the vtable.
        let vtbl = unsafe { *gpo.0 };
        // SAFETY: documented IGroupPolicyObject method on a valid object.
        let hr = unsafe {
            ((*vtbl).OpenLocalMachineGPO)(gpo.0.cast::<c_void>(), GPO_OPEN_LOAD_REGISTRY)
        };
        if hr < 0 {
            return Err(format!("OpenLocalMachineGPO failed: HRESULT {hr:#010X}"));
        }
        let mut root: HKEY = ptr::null_mut();
        // SAFETY: documented IGroupPolicyObject method; `root` is a valid out-pointer.
        let hr = unsafe {
            ((*vtbl).GetRegistryKey)(gpo.0.cast::<c_void>(), GPO_SECTION_MACHINE, &mut root)
        };
        if hr < 0 || root.is_null() {
            return Err(format!(
                "GetRegistryKey(GPO_SECTION_MACHINE) failed: HRESULT {hr:#010X}"
            ));
        }
        Ok(Self {
            root: KeyGuard(root),
            gpo,
            _com: com,
        })
    }

    fn save(&self) -> Result<(), String> {
        // SAFETY: `self.gpo.0` is a valid interface pointer.
        let vtbl = unsafe { *self.gpo.0 };
        // SAFETY: documented IGroupPolicyObject::Save for the machine section
        // with the registry extension and the Group Policy editor snap-in
        // GUIDs, as gpedit.msc itself saves.
        let hr = unsafe {
            ((*vtbl).Save)(
                self.gpo.0.cast::<c_void>(),
                1,
                1,
                &REGISTRY_EXTENSION_GUID,
                &CLSID_GPE_SNAPIN,
            )
        };
        if hr < 0 {
            return Err(format!(
                "IGroupPolicyObject::Save failed: HRESULT {hr:#010X}"
            ));
        }
        Ok(())
    }

    fn snapshot(&self) -> Result<RestrictionsSnapshot, String> {
        read_snapshot(self.root.0, RESTRICTIONS_KEY, 0)
    }

    /// Execute one step in this session's machine policy hive. Only the
    /// fixed key, the fixed list subkeys and the fixed flag names can be
    /// addressed (the step types allow nothing else).
    fn apply(&self, op: &WriteOp) -> Result<(), String> {
        let root = self.root.0;
        match op {
            WriteOp::CreateRestrictionsKey => create_key(root, RESTRICTIONS_KEY).map(drop),
            WriteOp::CreateList { list } => {
                let restr = open_existing(root, RESTRICTIONS_KEY)?;
                create_key(restr.0, list.key_name()).map(drop)
            }
            WriteOp::SetListEntry { list, name, text } => {
                validate_entry_name(name)?;
                GpoPolicyWriter::validate_hardware_id(text)?;
                let key = open_existing(root, &list_path(*list))?;
                set_value(&key, name, &RegValue::sz(text))
            }
            WriteOp::DeleteListEntry { list, name } => {
                validate_entry_name(name)?;
                match open_key(root, &list_path(*list), KEY_READ | KEY_WRITE)? {
                    Some(key) => delete_value(&key, name),
                    None => Ok(()),
                }
            }
            WriteOp::DeleteListIfEmpty { list } => {
                let Some(restr) = open_key(root, RESTRICTIONS_KEY, KEY_READ | KEY_WRITE)? else {
                    return Ok(());
                };
                delete_subkey_if_empty(&restr, list.key_name())
            }
            WriteOp::SetFlag { flag, value } => {
                if !value.is_restorable() {
                    return Err(format!(
                        "refused to write {}: value type {} is not allowed",
                        flag.value_name(),
                        value.kind
                    ));
                }
                let restr = open_existing(root, RESTRICTIONS_KEY)?;
                set_value(&restr, flag.value_name(), value)
            }
            WriteOp::DeleteFlag { flag } => {
                match open_key(root, RESTRICTIONS_KEY, KEY_READ | KEY_WRITE)? {
                    Some(restr) => delete_value(&restr, flag.value_name()),
                    None => Ok(()),
                }
            }
            WriteOp::DeleteRestrictionsKeyIfEmpty => {
                let parent = RESTRICTIONS_KEY
                    .rsplit_once('\\')
                    .map_or(RESTRICTIONS_KEY, |(p, _)| p);
                let Some(parent_key) = open_key(root, parent, KEY_READ | KEY_WRITE)? else {
                    return Ok(());
                };
                delete_subkey_if_empty(&parent_key, "Restrictions")
            }
        }
    }
}

#[cfg(windows)]
fn list_path(list: ListName) -> String {
    format!("{RESTRICTIONS_KEY}\\{}", list.key_name())
}

/// List entry names are short decimal numbers in policies RustWard writes;
/// names found in the store are accepted when they are plain text.
#[cfg(windows)]
fn validate_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control() || c == '\\') {
        return Err(format!("invalid list entry name '{name}'"));
    }
    Ok(())
}

#[cfg(windows)]
fn open_key(root: HKEY, path: &str, access: u32) -> Result<Option<KeyGuard>, String> {
    let wide = to_wide(path);
    let mut h: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and `h` is a valid out-pointer.
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, access, &mut h) };
    match rc {
        ERROR_SUCCESS => Ok(Some(KeyGuard(h))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(format!("RegOpenKeyExW({path}) failed with Win32 error {e}")),
    }
}

#[cfg(windows)]
fn open_existing(root: HKEY, path: &str) -> Result<KeyGuard, String> {
    open_key(root, path, KEY_READ | KEY_WRITE)?
        .ok_or_else(|| format!("{path} does not exist in the policy store"))
}

#[cfg(windows)]
fn create_key(root: HKEY, path: &str) -> Result<KeyGuard, String> {
    let wide = to_wide(path);
    let mut h: HKEY = ptr::null_mut();
    // SAFETY: valid NUL-terminated path, null class/security, valid out-pointer.
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            wide.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            ptr::null(),
            &mut h,
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS || h.is_null() {
        return Err(format!(
            "RegCreateKeyExW({path}) failed with Win32 error {rc}"
        ));
    }
    Ok(KeyGuard(h))
}

#[cfg(windows)]
fn set_value(key: &KeyGuard, name: &str, value: &RegValue) -> Result<(), String> {
    let bytes = value
        .bytes()
        .ok_or_else(|| format!("value {name}: malformed data"))?;
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(format!("value {name}: data too large"));
    }
    let wide = to_wide(name);
    let len = u32::try_from(bytes.len()).map_err(|_| format!("value {name}: data too large"))?;
    // SAFETY: open key handle, NUL-terminated name, `bytes` valid for `len` bytes.
    let rc = unsafe { RegSetValueExW(key.0, wide.as_ptr(), 0, value.kind, bytes.as_ptr(), len) };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW({name}) failed with Win32 error {rc}"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn delete_value(key: &KeyGuard, name: &str) -> Result<(), String> {
    let wide = to_wide(name);
    // SAFETY: open key handle and NUL-terminated value name.
    let rc = unsafe { RegDeleteValueW(key.0, wide.as_ptr()) };
    match rc {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        e => Err(format!(
            "RegDeleteValueW({name}) failed with Win32 error {e}"
        )),
    }
}

/// (subkeys, values) of an open key.
#[cfg(windows)]
fn key_counts(key: HKEY) -> Result<(u32, u32), String> {
    let mut subkeys = 0u32;
    let mut values = 0u32;
    // SAFETY: open key handle; every optional out-pointer may be null.
    let rc = unsafe {
        RegQueryInfoKeyW(
            key,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            &mut subkeys,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut values,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegQueryInfoKeyW failed with Win32 error {rc}"));
    }
    Ok((subkeys, values))
}

/// Delete `name` under `parent` only when it has no values and no subkeys.
/// (`RegDeleteKeyW` would also delete a key that still has values.)
#[cfg(windows)]
fn delete_subkey_if_empty(parent: &KeyGuard, name: &str) -> Result<(), String> {
    let Some(child) = open_key(parent.0, name, KEY_READ)? else {
        return Ok(());
    };
    let (subkeys, values) = key_counts(child.0)?;
    drop(child);
    if subkeys != 0 || values != 0 {
        return Ok(());
    }
    let wide = to_wide(name);
    // SAFETY: open parent handle and NUL-terminated subkey name; the key was
    // just checked to be empty.
    let rc = unsafe { RegDeleteKeyW(parent.0, wide.as_ptr()) };
    match rc {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        e => Err(format!("RegDeleteKeyW({name}) failed with Win32 error {e}")),
    }
}

/// Every value of an open key: (name, type, bytes).
#[cfg(windows)]
fn enum_values(key: HKEY, what: &str) -> Result<Vec<(String, u32, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut name_buf = vec![0u16; 16_384];
    let mut data = vec![0u8; 65_536];
    for index in 0..=u32::try_from(MAX_LIST_ENTRIES * 2).unwrap_or(u32::MAX) {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
        let mut data_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut kind = 0u32;
        // SAFETY: buffers and lengths are valid and writable; reserved is null.
        let rc = unsafe {
            RegEnumValueW(
                key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        match rc {
            ERROR_SUCCESS => {
                let n =
                    String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
                let bytes = data[..(data_len as usize).min(data.len())].to_vec();
                out.push((n, kind, bytes));
            }
            ERROR_NO_MORE_ITEMS => return Ok(out),
            e => return Err(format!("{what}: value #{index} not read (Win32 error {e})")),
        }
    }
    Err(format!("{what}: too many values"))
}

#[cfg(windows)]
fn enum_subkeys(key: HKEY, what: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut buf = vec![0u16; 256];
    for index in 0..4096u32 {
        let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` and `len` are valid; reserved, class and time may be null.
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                index,
                buf.as_mut_ptr(),
                &mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match rc {
            ERROR_SUCCESS => out.push(String::from_utf16_lossy(
                &buf[..(len as usize).min(buf.len())],
            )),
            ERROR_NO_MORE_ITEMS => return Ok(out),
            e => {
                return Err(format!(
                    "{what}: subkey #{index} not read (Win32 error {e})"
                ));
            }
        }
    }
    Err(format!("{what}: too many subkeys"))
}

/// Read the managed part of the Restrictions key under `root`. Read-only.
#[cfg(windows)]
fn read_snapshot(
    root: HKEY,
    path: &str,
    extra_access: u32,
) -> Result<RestrictionsSnapshot, String> {
    let Some(restr) = open_key(root, path, KEY_READ | extra_access)? else {
        return Ok(RestrictionsSnapshot::default());
    };
    let mut snap = RestrictionsSnapshot {
        key_exists: true,
        ..RestrictionsSnapshot::default()
    };
    for (name, kind, bytes) in enum_values(restr.0, path)? {
        match FlagName::from_value_name(&name) {
            Some(flag) => {
                snap.flags.insert(flag, RegValue::from_bytes(kind, &bytes));
            }
            None => snap.other_values += 1,
        }
    }
    for sub in enum_subkeys(restr.0, path)? {
        let Some(list) = ListName::from_key_name(&sub) else {
            snap.other_subkeys += 1;
            continue;
        };
        let sub_path = format!("{path}\\{sub}");
        let Some(key) = open_key(root, &sub_path, KEY_READ | extra_access)? else {
            continue;
        };
        let mut state = ListState {
            exists: true,
            ..ListState::default()
        };
        for (name, kind, bytes) in enum_values(key.0, &sub_path)? {
            if state.entries.len() >= MAX_LIST_ENTRIES {
                return Err(format!("{sub_path}: more than {MAX_LIST_ENTRIES} entries"));
            }
            state
                .entries
                .insert(name, RegValue::from_bytes(kind, &bytes));
        }
        snap.lists.insert(list, state);
    }
    Ok(snap)
}

impl GpoPolicyWriter {
    /// Managed Restrictions state in the Local Group Policy store
    /// (`Registry.pol`, loaded through `IGroupPolicyObject`). Read-only: the
    /// session is closed without saving.
    ///
    /// # Errors
    /// When the policy store cannot be opened or read.
    pub fn read_policy_store() -> Result<RestrictionsSnapshot, String> {
        #[cfg(windows)]
        {
            GpoSession::open()?.snapshot()
        }
        #[cfg(not(windows))]
        {
            Err("Local Group Policy operations require Windows".into())
        }
    }

    /// Managed Restrictions state in the effective registry
    /// (`HKLM\SOFTWARE\Policies\…`), as Windows' policy processing wrote it.
    /// Read-only (`KEY_READ`).
    ///
    /// # Errors
    /// When the key exists but cannot be read.
    pub fn read_effective_policy() -> Result<RestrictionsSnapshot, String> {
        #[cfg(windows)]
        {
            read_snapshot(HKEY_LOCAL_MACHINE, HKLM_RESTRICTIONS_PATH, KEY_WOW64_64KEY)
        }
        #[cfg(not(windows))]
        {
            Err("reading the Windows registry requires Windows".into())
        }
    }

    /// The bytes of the local machine policy file, for a durable backup
    /// before an edit. `Ok(None)` when the file does not exist yet. Read-only.
    ///
    /// # Errors
    /// When the file exists but cannot be read.
    pub fn registry_pol_bytes() -> Result<Option<Vec<u8>>, String> {
        #[cfg(windows)]
        {
            match std::fs::read(REGISTRY_POL_PATH) {
                Ok(b) => Ok(Some(b)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("{REGISTRY_POL_PATH} could not be read: {e}")),
            }
        }
        #[cfg(not(windows))]
        {
            Err("Local Group Policy operations require Windows".into())
        }
    }

    /// Execute one policy edit as a transaction through the supported Local
    /// Group Policy interface only.
    ///
    /// 1. Open an edit session and read the managed state.
    /// 2. `plan` computes the steps from exactly that state (and may persist
    ///    the baseline durably before anything is written).
    /// 3. Execute the steps in the session. On any error, or when the
    ///    session does not then hold the expected state, the session is
    ///    discarded without saving: the store is unchanged.
    /// 4. Save (`IGroupPolicyObject::Save`).
    /// 5. Read the store back in a **new** session and compare. On a
    ///    mismatch, or when saving failed, restore the state from step 1 in
    ///    another session and read that back too.
    ///
    /// Nothing is written to `HKLM\SOFTWARE\Policies` directly: Windows'
    /// policy processing does that after a refresh
    /// ([`Self::trigger_policy_refresh`]).
    ///
    /// # Errors
    /// [`TransactionFailure`] with the stage, whether the store may have been
    /// changed and, if so, whether restoring succeeded.
    pub fn execute_transaction(
        plan: &mut dyn FnMut(&RestrictionsSnapshot) -> Result<PlannedEdit, String>,
    ) -> Result<TransactionReport, TransactionFailure> {
        #[cfg(windows)]
        {
            if let Some(problem) = Self::registry_pol_problem() {
                return Err(TransactionFailure::unchanged("prepare", problem));
            }
            let session =
                GpoSession::open().map_err(|e| TransactionFailure::unchanged("prepare", e))?;
            let before = session
                .snapshot()
                .map_err(|e| TransactionFailure::unchanged("prepare", e))?;
            let edit = plan(&before).map_err(|e| TransactionFailure::unchanged("plan", e))?;
            for op in &edit.ops {
                session.apply(op).map_err(|e| {
                    TransactionFailure::unchanged(
                        "write",
                        format!("{}: {e} — nothing was saved", op.describe(&before)),
                    )
                })?;
            }
            let staged = session
                .snapshot()
                .map_err(|e| TransactionFailure::unchanged("pre_save_check", e))?;
            let diff = differences(&edit.expected, &staged);
            if !diff.is_empty() {
                return Err(TransactionFailure::unchanged(
                    "pre_save_check",
                    format!(
                        "the edit session does not hold the expected policy; nothing was saved: {}",
                        diff.join("; ")
                    ),
                ));
            }
            if let Err(e) = session.save() {
                drop(session);
                return Err(Self::compensate("save", e, &before));
            }
            drop(session);
            let after = match GpoSession::open().and_then(|s| s.snapshot()) {
                Ok(a) => a,
                Err(e) => return Err(Self::compensate("store_verification", e, &before)),
            };
            let diff = differences(&edit.expected, &after);
            if !diff.is_empty() {
                return Err(Self::compensate(
                    "store_verification",
                    format!(
                        "the saved policy store does not match the plan: {}",
                        diff.join("; ")
                    ),
                    &before,
                ));
            }
            Ok(TransactionReport {
                before,
                after,
                ops_applied: edit.ops.len(),
            })
        }
        #[cfg(not(windows))]
        {
            let _ = plan;
            Err(TransactionFailure::unchanged(
                "prepare",
                "Local Group Policy operations require Windows".into(),
            ))
        }
    }

    /// Restore the managed state captured at the start of a failed
    /// transaction, in a new session, and read it back.
    #[cfg(windows)]
    fn compensate(
        stage: &'static str,
        error: String,
        before: &RestrictionsSnapshot,
    ) -> TransactionFailure {
        let mut detail = Vec::new();
        let outcome = (|| -> Result<bool, String> {
            let session = GpoSession::open()?;
            let current = session.snapshot()?;
            if differences(before, &current).is_empty() {
                detail.push(
                    "the policy store still holds the state from before this operation".to_owned(),
                );
                return Ok(true);
            }
            let restore = plan_restore_exact(&current, before);
            detail.extend(restore.conflicts.iter().cloned());
            for op in &restore.ops {
                session.apply(op)?;
                detail.push(op.describe(&current));
            }
            session.save()?;
            drop(session);
            let check = GpoSession::open()?.snapshot()?;
            let remaining = differences(before, &check);
            detail.extend(remaining.iter().map(|d| format!("not restored: {d}")));
            Ok(remaining.is_empty())
        })();
        let rollback_succeeded = match outcome {
            Ok(ok) => Some(ok),
            Err(e) => {
                detail.push(format!("restoring failed: {e}"));
                Some(false)
            }
        };
        TransactionFailure {
            stage,
            error,
            store_changed: true,
            rollback_succeeded,
            rollback_detail: detail,
        }
    }
}

/// Absolute path of `pnputil.exe`. A LocalSystem service must not resolve a
/// bare executable name through the search path.
#[cfg(windows)]
fn pnputil_path() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::path::Path::new(&root)
        .join("System32")
        .join("pnputil.exe")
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
        // A well-formed USB storage instance ID passes validation. The
        // command itself is deliberately not executed from a unit test: on
        // Windows it would run pnputil against the build machine. Off
        // Windows, the platform error proves validation was passed.
        #[cfg(not(windows))]
        assert_eq!(
            GpoPolicyWriter::restart_device_instance(
                "USBSTOR\\Disk&Ven_VendorC&Prod_ProductCode&Rev_3.20\\0123456789"
            )
            .unwrap_err(),
            "pnputil requires Windows"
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
        assert!(GpoPolicyWriter::is_available());
    }
}
