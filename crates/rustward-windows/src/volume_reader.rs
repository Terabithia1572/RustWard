//! Read-only Windows physical disk, bus-type, and volume mount-point correlator.
//!
//! Correlates `DeviceRecord` nodes (`DiskDrive` instances) with physical disk
//! numbers (`\\.\PhysicalDriveN`), Windows bus types (`USB`, `NVMe`, `SATA`, `SCSI`),
//! mounted drive letters (`C:\`, `G:\`), and system/boot disk flags using
//! metadata-only IOCTLs (`dwDesiredAccess = 0`).
//!
//! NEVER writes to any drive, formats any partition, or opens USB filesystem contents.

use std::collections::HashMap;

/// Read-only runtime facts gathered for one `DiskDrive` PnP instance ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskVolumeFacts {
    pub disk_number: Option<u32>,
    pub bus_type: Option<String>,
    pub drive_letters: Vec<String>,
    pub volume_paths: Vec<String>,
    pub is_system_disk: bool,
}

/// Map `STORAGE_BUS_TYPE` Win32 integer constant into normalized transport label.
#[must_use]
pub fn storage_bus_type_name(bus_type: u32) -> &'static str {
    match bus_type {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        7 => "USB",
        8 => "RAID",
        10 => "SAS",
        11 => "SATA",
        14 => "Virtual",
        15 => "FileBackedVirtual",
        17 => "NVMe",
        _ => "Other",
    }
}

/// Collect disk/volume metadata keyed by upper-cased `DiskDrive` PnP instance ID.
/// Returns an empty map off Windows or when metadata queries are unavailable.
#[must_use]
pub fn collect_disk_volume_facts() -> HashMap<String, DiskVolumeFacts> {
    #[cfg(windows)]
    {
        imp::collect()
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FindFirstVolumeW,
        FindNextVolumeW, FindVolumeClose, GetDriveTypeW, GetLogicalDriveStringsW,
        GetVolumePathNamesForVolumeNameW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY,
        StorageDeviceProperty,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    // GUID_DEVINTERFACE_DISK = {53f56307-b6bf-11d0-94f2-00a0c91efb8b}
    static GUID_DEVINTERFACE_DISK: Guid = Guid {
        data1: 0x53f5_6307,
        data2: 0xb6bf,
        data3: 0x11d0,
        data4: [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b],
    };

    const DIGCF_PRESENT: u32 = 0x0000_0002;
    const DIGCF_DEVICEINTERFACE: u32 = 0x0000_0010;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOVABLE: u32 = 2;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SpDevinfoData {
        cbSize: u32,
        ClassGuid: Guid,
        DevInst: u32,
        Reserved: usize,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SpDeviceInterfaceData {
        cbSize: u32,
        InterfaceClassGuid: Guid,
        Flags: u32,
        Reserved: usize,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct SpDeviceInterfaceDetailDataWHeader {
        cbSize: u32,
        DevicePath: [u16; 1],
    }

    #[link(name = "setupapi")]
    unsafe extern "system" {
        fn SetupDiGetClassDevsW(
            ClassGuid: *const Guid,
            Enumerator: *const u16,
            hwndParent: isize,
            Flags: u32,
        ) -> *mut c_void;
        fn SetupDiEnumDeviceInterfaces(
            DeviceInfoSet: *mut c_void,
            DeviceInfoData: *const SpDevinfoData,
            InterfaceClassGuid: *const Guid,
            MemberIndex: u32,
            DeviceInterfaceData: *mut SpDeviceInterfaceData,
        ) -> i32;
        fn SetupDiGetDeviceInterfaceDetailW(
            DeviceInfoSet: *mut c_void,
            DeviceInterfaceData: *mut SpDeviceInterfaceData,
            DeviceInterfaceDetailData: *mut c_void,
            DeviceInterfaceDetailDataSize: u32,
            RequiredSize: *mut u32,
            DeviceInfoData: *mut SpDevinfoData,
        ) -> i32;
        fn SetupDiGetDeviceInstanceIdW(
            DeviceInfoSet: *mut c_void,
            DeviceInfoData: *const SpDevinfoData,
            DeviceInstanceId: *mut u16,
            DeviceInstanceIdSize: u32,
            RequiredSize: *mut u32,
        ) -> i32;
        fn SetupDiDestroyDeviceInfoList(DeviceInfoSet: *mut c_void) -> i32;
    }

    fn utf16z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_disk_number_and_bus(path_w: &[u16]) -> (Option<u32>, Option<String>) {
        // SAFETY: `path_w` is NUL-terminated UTF-16 and `dwDesiredAccess=0` requests metadata-only access.
        let handle: HANDLE = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return (None, None);
        }

        // SAFETY: `STORAGE_DEVICE_NUMBER` is a plain C-repr POD struct of integers.
        let mut sdn: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
        let mut bytes: u32 = 0;
        // SAFETY: `handle` is open and `&raw mut sdn` points to writable stack storage of `size_of::<STORAGE_DEVICE_NUMBER>()` bytes.
        let ok_num = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                ptr::null(),
                0,
                (&raw mut sdn).cast(),
                u32::try_from(std::mem::size_of::<STORAGE_DEVICE_NUMBER>()).unwrap_or(0),
                &raw mut bytes,
                ptr::null_mut(),
            )
        };
        let disk_num = if ok_num != 0 {
            Some(sdn.DeviceNumber)
        } else {
            None
        };

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 512];
        // SAFETY: `handle` is open and `query` / `buf` are valid aligned buffers for `IOCTL_STORAGE_QUERY_PROPERTY`.
        let ok_bus = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&raw const query).cast(),
                u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).unwrap_or(0),
                buf.as_mut_ptr().cast(),
                u32::try_from(buf.len()).unwrap_or(512),
                &raw mut bytes,
                ptr::null_mut(),
            )
        };
        let bus_type = if ok_bus != 0
            && usize::try_from(bytes).unwrap_or(0)
                >= std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>()
        {
            // SAFETY: `bytes >= size_of::<STORAGE_DEVICE_DESCRIPTOR>()` and `buf` is 512 bytes.
            let desc = unsafe { &*(buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
            Some(storage_bus_type_name(desc.BusType as u32).to_owned())
        } else {
            None
        };

        // SAFETY: `handle` is a valid non-null `HANDLE` returned by `CreateFileW`.
        unsafe {
            CloseHandle(handle);
        }
        (disk_num, bus_type)
    }

    fn query_volume_disk_number(root_path: &str) -> Option<u32> {
        let trimmed = root_path.trim_end_matches('\\');
        if trimmed.is_empty() {
            return None;
        }
        let dos_path = if trimmed.starts_with("\\\\?\\") {
            trimmed.to_owned()
        } else {
            format!("\\\\.\\{trimmed}")
        };
        let w = utf16z(&dos_path);
        let (num, _) = query_disk_number_and_bus(&w);
        num
    }

    fn system_drive_letter() -> Option<String> {
        let mut buf = [0u16; 260];
        // SAFETY: `buf` provides 260 writable `u16` elements matching the passed length.
        let len = unsafe {
            GetSystemWindowsDirectoryW(buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(260))
        };
        if len == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        s.get(..2).map(|d| format!("{d}\\").to_ascii_uppercase())
    }

    pub fn collect() -> HashMap<String, DiskVolumeFacts> {
        let mut disk_to_drives: HashMap<u32, Vec<String>> = HashMap::new();
        let mut disk_to_volumes: HashMap<u32, Vec<String>> = HashMap::new();
        let mut system_disks: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let sys_drive = system_drive_letter();

        // 1. Correlate logical drive letters (`C:\`, `G:\`, ...) -> physical DiskNumber.
        let mut drives_buf = [0u16; 512];
        // SAFETY: `drives_buf` has 512 writable UTF-16 units matching `nBufferLength`.
        let n = unsafe {
            GetLogicalDriveStringsW(
                u32::try_from(drives_buf.len()).unwrap_or(512),
                drives_buf.as_mut_ptr(),
            )
        };
        if n > 0 && (n as usize) <= drives_buf.len() {
            let mut idx = 0;
            while idx < n as usize {
                let end = drives_buf[idx..n as usize]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| idx + p)
                    .unwrap_or(n as usize);
                if end == idx {
                    break;
                }
                let slice = &drives_buf[idx..=end];
                let drive =
                    String::from_utf16_lossy(&slice[..slice.len() - 1]).to_ascii_uppercase();
                // SAFETY: `slice` ends at `drives_buf[end] == 0`, so `slice.as_ptr()` is NUL-terminated.
                let dtype = unsafe { GetDriveTypeW(slice.as_ptr()) };
                if (dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE)
                    && let Some(disk_num) = query_volume_disk_number(&drive)
                {
                    if sys_drive.as_deref() == Some(drive.as_str()) {
                        system_disks.insert(disk_num);
                    }
                    let list = disk_to_drives.entry(disk_num).or_default();
                    if !list.contains(&drive) {
                        list.push(drive);
                    }
                }
                idx = end + 1;
            }
        }

        // 2. Correlate Volume GUID paths -> physical DiskNumber & mount paths.
        let mut vol_buf = [0u16; 260];
        // SAFETY: `vol_buf` is a 260-element writable UTF-16 output buffer.
        let find = unsafe {
            FindFirstVolumeW(
                vol_buf.as_mut_ptr(),
                u32::try_from(vol_buf.len()).unwrap_or(260),
            )
        };
        if find != INVALID_HANDLE_VALUE && !find.is_null() {
            loop {
                let end = vol_buf.iter().position(|&c| c == 0).unwrap_or(0);
                let vol = String::from_utf16_lossy(&vol_buf[..end]);
                if let Some(disk_num) = query_volume_disk_number(&vol) {
                    let vlist = disk_to_volumes.entry(disk_num).or_default();
                    if !vlist.contains(&vol) {
                        vlist.push(vol);
                    }
                    let mut mp_buf = [0u16; 512];
                    let mut needed: u32 = 0;
                    // SAFETY: `vol_buf` is NUL-terminated by `FindFirstVolumeW`/`FindNextVolumeW`, and `mp_buf` holds 512 UTF-16 units.
                    let ok = unsafe {
                        GetVolumePathNamesForVolumeNameW(
                            vol_buf.as_ptr(),
                            mp_buf.as_mut_ptr(),
                            u32::try_from(mp_buf.len()).unwrap_or(512),
                            &raw mut needed,
                        )
                    };
                    if ok != 0 {
                        let mut p = 0;
                        while p < mp_buf.len() && mp_buf[p] != 0 {
                            let mend = mp_buf[p..]
                                .iter()
                                .position(|&c| c == 0)
                                .map(|q| p + q)
                                .unwrap_or(mp_buf.len());
                            let mount =
                                String::from_utf16_lossy(&mp_buf[p..mend]).to_ascii_uppercase();
                            if !mount.is_empty() {
                                if sys_drive.as_deref() == Some(mount.as_str()) {
                                    system_disks.insert(disk_num);
                                }
                                let dlist = disk_to_drives.entry(disk_num).or_default();
                                if !dlist.contains(&mount) {
                                    dlist.push(mount);
                                }
                            }
                            p = mend + 1;
                        }
                    }
                }
                // SAFETY: `find` is a valid search handle and `vol_buf` has 260 UTF-16 units.
                if unsafe {
                    FindNextVolumeW(
                        find,
                        vol_buf.as_mut_ptr(),
                        u32::try_from(vol_buf.len()).unwrap_or(260),
                    )
                } == 0
                {
                    break;
                }
            }
            // SAFETY: `find` was returned by `FindFirstVolumeW` and is closed once on loop exit.
            unsafe {
                FindVolumeClose(find);
            }
        }

        // 3. Enumerate present DiskDrive interfaces -> map PnP InstanceId to DiskNumber + BusType.
        let mut out = HashMap::new();
        // SAFETY: `GUID_DEVINTERFACE_DISK` is valid and the returned device info set is freed via `SetupDiDestroyDeviceInfoList`.
        let hdev = unsafe {
            SetupDiGetClassDevsW(
                &raw const GUID_DEVINTERFACE_DISK,
                ptr::null(),
                0,
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if hdev == INVALID_HANDLE_VALUE || hdev.is_null() {
            return out;
        }

        let mut index: u32 = 0;
        loop {
            let mut if_data = SpDeviceInterfaceData {
                cbSize: u32::try_from(std::mem::size_of::<SpDeviceInterfaceData>()).unwrap_or(32),
                InterfaceClassGuid: Guid {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
                Flags: 0,
                Reserved: 0,
            };
            // SAFETY: `hdev` is valid and `if_data.cbSize` is initialized before calling `SetupDiEnumDeviceInterfaces`.
            if unsafe {
                SetupDiEnumDeviceInterfaces(
                    hdev,
                    ptr::null(),
                    &raw const GUID_DEVINTERFACE_DISK,
                    index,
                    &raw mut if_data,
                )
            } == 0
            {
                break;
            }
            index += 1;

            let mut req_size: u32 = 0;
            // SAFETY: Two-call pattern querying required byte size for device interface detail.
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    hdev,
                    &raw mut if_data,
                    ptr::null_mut(),
                    0,
                    &raw mut req_size,
                    ptr::null_mut(),
                );
            }
            if !(8..=16384).contains(&req_size) {
                continue;
            }
            let mut detail_buf = vec![0u8; req_size as usize];
            let cb_detail =
                u32::try_from(std::mem::size_of::<SpDeviceInterfaceDetailDataWHeader>())
                    .unwrap_or(8);
            // SAFETY: detail_buf starts with SpDeviceInterfaceDetailDataWHeader (DWORD cbSize).
            unsafe {
                (*(detail_buf
                    .as_mut_ptr()
                    .cast::<SpDeviceInterfaceDetailDataWHeader>()))
                .cbSize = cb_detail;
            }
            let mut dev_info = SpDevinfoData {
                cbSize: u32::try_from(std::mem::size_of::<SpDevinfoData>()).unwrap_or(32),
                ClassGuid: Guid {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
                DevInst: 0,
                Reserved: 0,
            };
            // SAFETY: `detail_buf` is allocated to `req_size` bytes with valid `cbSize` header, and `dev_info.cbSize` is set.
            if unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    hdev,
                    &raw mut if_data,
                    detail_buf.as_mut_ptr().cast(),
                    req_size,
                    ptr::null_mut(),
                    &raw mut dev_info,
                )
            } == 0
            {
                continue;
            }

            // SAFETY: `req_size >= 8`, so reading `(req_size - 4) / 2` `u16`s from offset 4 stays inside `detail_buf`.
            let u16_slice = unsafe {
                std::slice::from_raw_parts(
                    detail_buf.as_ptr().add(4).cast::<u16>(),
                    (req_size as usize - 4) / 2,
                )
            };
            let end = u16_slice
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_slice.len());
            let mut path_w = u16_slice[..end].to_vec();
            path_w.push(0);

            let mut inst_buf = [0u16; 512];
            let mut inst_req: u32 = 0;
            // SAFETY: `hdev` and `dev_info` identify a valid devnode and `inst_buf` has 512 writable `u16` elements.
            if unsafe {
                SetupDiGetDeviceInstanceIdW(
                    hdev,
                    &raw const dev_info,
                    inst_buf.as_mut_ptr(),
                    u32::try_from(inst_buf.len()).unwrap_or(512),
                    &raw mut inst_req,
                )
            } == 0
            {
                continue;
            }
            let inst_end = inst_buf.iter().position(|&c| c == 0).unwrap_or(0);
            let instance_id = String::from_utf16_lossy(&inst_buf[..inst_end]).to_ascii_uppercase();
            if instance_id.is_empty() {
                continue;
            }

            let (disk_number, bus_type) = query_disk_number_and_bus(&path_w);
            let drive_letters = disk_number
                .and_then(|d| disk_to_drives.get(&d).cloned())
                .unwrap_or_default();
            let volume_paths = disk_number
                .and_then(|d| disk_to_volumes.get(&d).cloned())
                .unwrap_or_default();
            let is_system_disk = disk_number.is_some_and(|d| system_disks.contains(&d));

            out.insert(
                instance_id,
                DiskVolumeFacts {
                    disk_number,
                    bus_type,
                    drive_letters,
                    volume_paths,
                    is_system_disk,
                },
            );
        }

        // SAFETY: `hdev` was allocated by `SetupDiGetClassDevsW` above and is destroyed once.
        unsafe {
            SetupDiDestroyDeviceInfoList(hdev);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_type_names_map_cleanly() {
        assert_eq!(storage_bus_type_name(7), "USB");
        assert_eq!(storage_bus_type_name(17), "NVMe");
        assert_eq!(storage_bus_type_name(11), "SATA");
        assert_eq!(storage_bus_type_name(1), "SCSI");
    }

    #[test]
    fn volume_reader_source_uses_only_metadata_zero_access() {
        let src = include_str!("volume_reader.rs");
        // Verify outside this test module nothing requests write/delete access.
        let code = src.split("#[cfg(test)]").next().unwrap();
        for forbidden in [
            "GENERIC_WRITE",
            "GENERIC_READ",
            "FILE_WRITE_DATA",
            "DeleteFile",
            "WriteFile",
        ] {
            assert!(
                !code.contains(forbidden),
                "volume_reader must never use {forbidden}"
            );
        }
    }
}
