//! V1.2 policy correctness, transactional GPO rollback, manufacturer catalog,
//! notification accuracy (Code 1 vs Code 28), and USB-tree recovery targeting tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use rustward_app::{
    AppConfig, AppService, BackendKind, GpoBackend, GpoCompoundSpec, InventorySource, PolicySource,
    default_policy_state,
};
use rustward_core::device::DeviceSnapshot;
use rustward_core::policy::PolicyEnforcementMode;
use rustward_core::policy_edit::BulkManufacturerAction;
use rustward_enforcement::device_install::RESTRICTIONS_KEY;
use rustward_enforcement::policy_inspect::{CapturedPolicy, OsFacts, SetupApiDenialRecord};
use rustward_enforcement::policy_state::{PolicySnapshot, RegData};
use rustward_ipc::messages::{
    AccessLevel, AuthoritativePolicyStatus, EventQuery, NotificationFeedView, Request, ResponseBody,
};
use rustward_ipc::rpc::Handler;
use rustward_ipc::{ClientIdentity, ErrorCode, IdentitySource};
use rustward_storage::{ManualClock, Store};

const MIXED_USB_AND_INTERNAL_SNAPSHOT: &str = r#"{
  "schema_version": 1,
  "source": {
    "kind": "live",
    "computer_name": "TEST-VM",
    "collected_unix_seconds": 1794200000,
    "includes_non_present": true
  },
  "devices": [
    {
      "instance_id": "SCSI\\DISK&VEN_NVME&PROD_VMWARE_VIRTUAL_N\\INTERNAL_OS_0",
      "class_name": "DiskDrive",
      "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
      "service": "disk",
      "parent_instance_id": "PCI\\VEN_15AD&DEV_07F0\\0000",
      "hardware_ids": [
        "SCSI\\DiskNVMe____VMware_Virtual_N1.0_",
        "SCSI\\DiskNVMe____VMware_Virtual_N",
        "GenDisk"
      ],
      "compatible_ids": ["SCSI\\Disk", "GenDisk"],
      "friendly_name": "VMware Virtual NVMe Disk",
      "bus_type": "NVMe",
      "disk_number": 0,
      "volume_paths": ["C:\\"],
      "drive_letters": ["C:"],
      "is_system_disk": true,
      "present": true,
      "problem_code": 0
    },
    {
      "instance_id": "USB\\VID_0951&PID_1666\\KINGSTON_LAB_01",
      "class_guid": "{36fc9e60-c465-11cf-8056-444553540000}",
      "class_name": "USB",
      "service": "USBSTOR",
      "description": "USB Mass Storage Device",
      "present": true
    },
    {
      "instance_id": "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_\\KINGSTON_LAB_01&0",
      "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
      "class_name": "DiskDrive",
      "service": "disk",
      "parent_instance_id": "USB\\VID_0951&PID_1666\\KINGSTON_LAB_01",
      "hardware_ids": [
        "USBSTOR\\DiskKingstonDataTraveler_3.0____",
        "USBSTOR\\DiskKingston",
        "GenDisk"
      ],
      "compatible_ids": ["USBSTOR\\Disk", "USBSTOR\\RAW", "GenDisk"],
      "friendly_name": "Kingston DataTraveler 3.0 USB Device",
      "bus_type": "USB",
      "disk_number": 1,
      "volume_paths": ["E:\\"],
      "drive_letters": ["E:"],
      "is_system_disk": false,
      "present": true,
      "problem_code": 0
    },
    {
      "instance_id": "USB\\VID_0781&PID_55A3\\SANDISK_UASP_01",
      "class_guid": "{36fc9e60-c465-11cf-8056-444553540000}",
      "class_name": "USB",
      "service": "UASPStor",
      "description": "USB Attached SCSI (UAS) Mass Storage Device",
      "present": true
    },
    {
      "instance_id": "SCSI\\DISK&VEN_USB&PROD_SANDISK_3.2GEN1&REV_1.00\\SANDISK_UASP_01&0",
      "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
      "class_name": "DiskDrive",
      "service": "disk",
      "parent_instance_id": "USB\\VID_0781&PID_55A3\\SANDISK_UASP_01",
      "hardware_ids": [
        "SCSI\\Disk_____USB_SanDisk_3.2Gen11.00",
        "SCSI\\Disk_____USB_SanDisk_3.2Gen1",
        "GenDisk"
      ],
      "compatible_ids": ["SCSI\\Disk", "SCSI\\RAW", "GenDisk"],
      "friendly_name": "USB SanDisk 3.2Gen1 SCSI Disk Device",
      "bus_type": "USB",
      "disk_number": 2,
      "volume_paths": ["G:\\"],
      "drive_letters": ["G:"],
      "is_system_disk": false,
      "present": true,
      "problem_code": 0
    },
    {
      "instance_id": "USB\\VID_CAFE&PID_BABE\\UNKNOWN_USB_01",
      "class_guid": "{36fc9e60-c465-11cf-8056-444553540000}",
      "class_name": "USB",
      "service": "USBSTOR",
      "description": "USB Mass Storage Device",
      "present": true
    },
    {
      "instance_id": "USBSTOR\\DISK&VEN_UNKNOWN&PROD_MYSTERY_FLASH&REV_1.00\\UNKNOWN_USB_01&0",
      "class_guid": "{4d36e967-e325-11ce-bfc1-08002be10318}",
      "class_name": "DiskDrive",
      "service": "disk",
      "parent_instance_id": "USB\\VID_CAFE&PID_BABE\\UNKNOWN_USB_01",
      "hardware_ids": [
        "USBSTOR\\DiskUnknown_Mystery_Flash___1.00",
        "GenDisk"
      ],
      "compatible_ids": ["USBSTOR\\Disk", "GenDisk"],
      "friendly_name": "Unknown Mystery Flash USB Device",
      "bus_type": "USB",
      "is_system_disk": false,
      "present": true,
      "problem_code": 1
    }
  ]
}"#;

#[derive(Clone)]
struct Inv(Arc<Mutex<DeviceSnapshot>>);
impl InventorySource for Inv {
    fn collect(&mut self) -> Result<(DeviceSnapshot, Vec<String>), String> {
        Ok((self.0.lock().unwrap().clone(), vec![]))
    }
    fn kind(&self) -> &'static str {
        "live"
    }
}

#[derive(Clone, Default)]
struct PolExtra {
    denials: Vec<SetupApiDenialRecord>,
    os: OsFacts,
    read_errors: Vec<String>,
    setupapi_log_readable: bool,
}

#[derive(Clone)]
struct Pol(Arc<Mutex<PolicySnapshot>>, Arc<Mutex<PolExtra>>);

impl Pol {
    fn new(pol: Arc<Mutex<PolicySnapshot>>) -> Self {
        Self(
            pol,
            Arc::new(Mutex::new(PolExtra {
                setupapi_log_readable: true,
                ..PolExtra::default()
            })),
        )
    }
    fn set_denial(&self, instance_id: &str, active: bool) {
        let upper = instance_id.to_ascii_uppercase();
        let mut extra = self.1.lock().unwrap();
        extra
            .denials
            .retain(|r| !r.instance_id.eq_ignore_ascii_case(&upper));
        if active {
            extra.denials.push(SetupApiDenialRecord {
                instance_id: upper,
                section_start: Some("2026/11/14 12:00:00.000".into()),
                error_detail: Some(
                    "Error 0xe0000248: The installation of this device is forbidden by system policy."
                        .into(),
                ),
            });
        }
    }
    fn set_os(&self, os: OsFacts) {
        self.1.lock().unwrap().os = os;
    }
    fn set_read_errors(&self, errs: Vec<String>) {
        self.1.lock().unwrap().read_errors = errs;
    }
    fn set_setupapi_readable(&self, readable: bool) {
        self.1.lock().unwrap().setupapi_log_readable = readable;
    }
}
impl PolicySource for Pol {
    fn capture(&self, now_ms: i64) -> Result<CapturedPolicy, String> {
        let values = self.0.lock().unwrap().clone();
        let extra = self.1.lock().unwrap().clone();
        Ok(CapturedPolicy {
            captured_ms: now_ms,
            key_present: !values.values.is_empty(),
            values,
            read_errors: extra.read_errors,
            os: extra.os,
            setupapi_log_readable: extra.setupapi_log_readable,
            setupapi_active_denials: extra.denials,
            ..CapturedPolicy::default()
        })
    }
    fn name(&self) -> &'static str {
        "v12_test_policy_source"
    }
}

#[derive(Default)]
struct FaultableMockGpo {
    pol: Arc<Mutex<PolicySnapshot>>,
    applied_specs: Mutex<Vec<GpoCompoundSpec>>,
    restarted: Mutex<Vec<(String, bool)>>,
    fail_next_write: Mutex<bool>,
    dirty_before_fail_write: Mutex<bool>,
    corrupt_next_readback: Mutex<bool>,
    corrupt_next_retroactive_flag: Mutex<bool>,
    restore_snapshot_calls: Mutex<Vec<PolicySnapshot>>,
}

impl FaultableMockGpo {
    fn new(pol: Arc<Mutex<PolicySnapshot>>) -> Self {
        Self {
            pol,
            ..Self::default()
        }
    }

    fn strip_managed(mut snap: PolicySnapshot) -> PolicySnapshot {
        let managed_flags = [
            "AllowDenyLayered",
            "DenyDeviceClassesRetroactive",
            "DenyDeviceIDsRetroactive",
            "DenyInstanceIDsRetroactive",
            "AllowInstanceIDs",
            "DenyInstanceIDs",
            "AllowDeviceIDs",
            "DenyDeviceIDs",
            "DenyDeviceClasses",
        ];
        let managed_subkeys = [
            format!(r"{RESTRICTIONS_KEY}\AllowInstanceIDs"),
            format!(r"{RESTRICTIONS_KEY}\DenyInstanceIDs"),
            format!(r"{RESTRICTIONS_KEY}\AllowDeviceIDs"),
            format!(r"{RESTRICTIONS_KEY}\DenyDeviceIDs"),
            format!(r"{RESTRICTIONS_KEY}\DenyDeviceClasses"),
        ];
        let keys: Vec<_> = snap.values.keys().cloned().collect();
        for vr in keys {
            let remove = (vr.key.eq_ignore_ascii_case(RESTRICTIONS_KEY)
                && managed_flags
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&vr.name)))
                || managed_subkeys
                    .iter()
                    .any(|sk| vr.key.eq_ignore_ascii_case(sk));
            if remove {
                snap.values.remove(&vr);
                snap.value_types.remove(&vr);
            }
        }
        snap
    }

    fn write_list(mut snap: PolicySnapshot, list_name: &str, items: &[String]) -> PolicySnapshot {
        if items.is_empty() {
            return snap;
        }
        snap = snap.with(RESTRICTIONS_KEY, list_name, RegData::Dword(1));
        let subkey = format!(r"{RESTRICTIONS_KEY}\{list_name}");
        for (i, item) in items.iter().enumerate() {
            snap = snap.with(&subkey, &(i + 1).to_string(), RegData::Sz(item.clone()));
        }
        snap
    }

    fn write_spec_to_snapshot(&self, spec: &GpoCompoundSpec) {
        let existing = self.pol.lock().unwrap().clone();
        let mut snap = Self::strip_managed(existing);
        if !spec.is_empty() {
            snap = snap
                .with(
                    RESTRICTIONS_KEY,
                    "AllowDenyLayered",
                    RegData::Dword(if spec.layered { 1 } else { 0 }),
                )
                .with(
                    RESTRICTIONS_KEY,
                    "DenyDeviceClassesRetroactive",
                    RegData::Dword(if spec.deny_device_classes_retroactive {
                        1
                    } else {
                        0
                    }),
                )
                .with(
                    RESTRICTIONS_KEY,
                    "DenyDeviceIDsRetroactive",
                    RegData::Dword(if spec.deny_device_ids_retroactive {
                        1
                    } else {
                        0
                    }),
                )
                .with(
                    RESTRICTIONS_KEY,
                    "DenyInstanceIDsRetroactive",
                    RegData::Dword(if spec.deny_instance_ids_retroactive {
                        1
                    } else {
                        0
                    }),
                );
            snap = Self::write_list(snap, "AllowInstanceIDs", &spec.allow_instance_ids);
            snap = Self::write_list(snap, "DenyInstanceIDs", &spec.deny_instance_ids);
            snap = Self::write_list(snap, "AllowDeviceIDs", &spec.allow_device_ids);
            snap = Self::write_list(snap, "DenyDeviceIDs", &spec.deny_device_ids);
            snap = Self::write_list(snap, "DenyDeviceClasses", &spec.deny_device_classes);
        }
        *self.pol.lock().unwrap() = snap;
    }
}

impl GpoBackend for FaultableMockGpo {
    fn check_capability(&self) -> Result<(), String> {
        Ok(())
    }

    fn apply_compound_spec(&self, spec: &GpoCompoundSpec) -> Result<(), String> {
        self.applied_specs.lock().unwrap().push(spec.clone());
        let mut fail = self.fail_next_write.lock().unwrap();
        if *fail {
            *fail = false;
            let mut dirty = self.dirty_before_fail_write.lock().unwrap();
            if *dirty {
                *dirty = false;
                *self.pol.lock().unwrap() = PolicySnapshot::default().with(
                    RESTRICTIONS_KEY,
                    "PartialDirtyFlag",
                    RegData::Dword(99),
                );
            }
            return Err("simulated GPO COM failure".into());
        }
        let mut corrupt = self.corrupt_next_readback.lock().unwrap();
        if *corrupt {
            *corrupt = false;
            // Omit AllowDeviceIDs and AllowInstanceIDs to trigger readback verification mismatch.
            let mut degraded = spec.clone();
            degraded.allow_device_ids.clear();
            degraded.allow_instance_ids.clear();
            self.write_spec_to_snapshot(&degraded);
            return Ok(());
        }
        let mut corrupt_flag = self.corrupt_next_retroactive_flag.lock().unwrap();
        if *corrupt_flag {
            *corrupt_flag = false;
            let mut degraded = spec.clone();
            degraded.deny_device_ids_retroactive = !spec.deny_device_ids_retroactive;
            degraded.deny_instance_ids_retroactive = !spec.deny_instance_ids_retroactive;
            self.write_spec_to_snapshot(&degraded);
            return Ok(());
        }
        self.write_spec_to_snapshot(spec);
        Ok(())
    }

    fn restore_compound_policy(
        &self,
        third_party_denies: &[String],
        third_party_allows: &[String],
    ) -> Result<(), String> {
        let mut spec = GpoCompoundSpec::default();
        spec.deny_device_ids = third_party_denies.to_vec();
        spec.allow_device_ids = third_party_allows.to_vec();
        spec.layered = !spec.deny_device_ids.is_empty() || !spec.allow_device_ids.is_empty();
        self.write_spec_to_snapshot(&spec);
        Ok(())
    }

    fn restore_policy_snapshot(&self, snapshot: &PolicySnapshot) -> Result<(), String> {
        self.restore_snapshot_calls
            .lock()
            .unwrap()
            .push(snapshot.clone());
        *self.pol.lock().unwrap() = snapshot.clone();
        Ok(())
    }

    fn restart_usb_storage_device_instance(
        &self,
        instance_id: &str,
        verified_usb_backed: bool,
    ) -> Result<(), String> {
        if !verified_usb_backed {
            return Err("refusing non-USB device restart".into());
        }
        self.restarted
            .lock()
            .unwrap()
            .push((instance_id.to_owned(), verified_usb_backed));
        Ok(())
    }

    fn trigger_refresh(&self) {}
    fn trigger_rescan(&self) {}
}

fn admin() -> ClientIdentity {
    ClientIdentity {
        account: "TEST-VM\\admin".into(),
        sid: None,
        is_administrator: true,
        elevated: true,
        source: IdentitySource::Test,
        channel_max_access: AccessLevel::Administrator,
    }
}

struct Rig {
    service: AppService,
    _inv: Inv,
    pol: Pol,
    gpo: Arc<FaultableMockGpo>,
}

fn rig() -> Rig {
    let clock = Arc::new(ManualClock::new(1_794_200_000_000));
    let inv = Inv(Arc::new(Mutex::new(
        DeviceSnapshot::from_json(MIXED_USB_AND_INTERNAL_SNAPSHOT).unwrap(),
    )));
    let pol = Pol::new(Arc::new(Mutex::new(PolicySnapshot::default())));
    let gpo = Arc::new(FaultableMockGpo::new(Arc::clone(&pol.0)));
    let gpo_dyn: Arc<dyn GpoBackend> = gpo.clone();
    let service = AppService::new(
        Store::open_in_memory(clock.clone()).unwrap(),
        clock,
        Box::new(inv.clone()),
        AppConfig {
            backend: BackendKind::WindowsService,
            allow_synthetic: false,
            backup_dir: None,
            database_location: "memory".into(),
            app_version: "1.2.0-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_policy_source(Box::new(pol.clone()))
    .with_gpo_backend(gpo_dyn);
    service.refresh_inventory().unwrap();
    Rig {
        service,
        _inv: inv,
        pol,
        gpo,
    }
}

fn policy_version(r: &Rig) -> u64 {
    match r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    {
        ResponseBody::Manufacturers(m) => m.policy_version,
        other => panic!("{other:?}"),
    }
}

#[test]
fn default_deny_and_default_allow_modes_and_layered_gpo() {
    let r = rig();
    let v = policy_version(&r);

    let ResponseBody::BulkApplyResult(res) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: v,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!("expected BulkApplyResult");
    };
    // GPO write + readback succeeded, but connected denied USB targets have no Code 28 evidence yet:
    // V1.2.1 MUST honestly report AppliedToWindows (never VerifiedInWindows) until real blocking is observed.
    assert_eq!(res.status, AuthoritativePolicyStatus::AppliedToWindows);
    let plan0 = res.windows_plan.as_ref().unwrap();
    assert!(plan0.verification.policy_readback_ok);
    assert!(!plan0.verification.device_enforcement_verified);
    assert!(!res.rollback_performed);
    assert!(res.error_detail.is_none());

    let last_spec = r.gpo.applied_specs.lock().unwrap().last().cloned().unwrap();
    assert!(last_spec.layered);
    // DenyDeviceClassesRetroactive MUST stay false even when retroactive=true.
    assert!(!last_spec.deny_device_classes_retroactive);
    assert!(
        last_spec
            .deny_device_classes
            .iter()
            .any(|g| g.eq_ignore_ascii_case("{4d36e967-e325-11ce-bfc1-08002be10318}")),
        "DefaultDeny must block DiskDrive setup class cleanly"
    );
    assert!(
        last_spec
            .allow_instance_ids
            .iter()
            .any(|id| id.contains("INTERNAL_OS_0")),
        "Internal NVMe disk must remain in AllowInstanceIDs: {:?}",
        last_spec.allow_instance_ids
    );
    assert!(
        last_spec
            .deny_instance_ids
            .iter()
            .any(|id| id.contains("SANDISK_UASP_01") || id.contains("UNKNOWN_USB_01")),
        "Non-allowed present USB instances must be in DenyInstanceIDs: {:?}",
        last_spec.deny_instance_ids
    );
    assert!(
        !last_spec
            .allow_device_ids
            .iter()
            .any(|id| id.contains('*') || id.contains('?') || id.eq_ignore_ascii_case("GenDisk")),
        "Generic or wildcard entries must never enter GPO lists"
    );

    let ResponseBody::Manufacturers(m) = r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(m.enforcement_mode, PolicyEnforcementMode::DefaultDeny);
    assert_eq!(
        m.authoritative_status,
        AuthoritativePolicyStatus::AppliedToWindows
    );
    let ResponseBody::CompoundPolicyPlan(plan_unverified) = r
        .service
        .handle(&Request::GetCompoundPolicyPlan, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert!(plan_unverified.verification.policy_readback_ok);
    assert!(!plan_unverified.verification.device_enforcement_verified);

    // Now simulate Windows genuinely blocking SanDisk UASP and Unknown USB (Code 28):
    let mut blocked_disk_ids = Vec::new();
    {
        let mut s = r._inv.0.lock().unwrap();
        for d in &mut s.devices {
            if d.instance_id.contains("SANDISK_UASP_01") || d.instance_id.contains("UNKNOWN_USB_01")
            {
                d.problem_code = Some(28);
                d.service = None;
                d.drive_letters.clear();
                d.volume_paths.clear();
                if d.class_name.as_deref() == Some("DiskDrive") {
                    blocked_disk_ids.push(d.instance_id.clone());
                }
            }
        }
    }
    for id in &blocked_disk_ids {
        r.pol.set_denial(id, true);
    }
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Manufacturers(m_verified) = r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(
        m_verified.authoritative_status,
        AuthoritativePolicyStatus::VerifiedInWindows
    );
    let ResponseBody::CompoundPolicyPlan(plan_verified) = r
        .service
        .handle(&Request::GetCompoundPolicyPlan, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert!(plan_verified.verification.device_enforcement_verified);
    assert_eq!(
        plan_verified.verification.stage_code,
        "device_enforcement_verified"
    );

    let sir = m
        .manufacturers
        .iter()
        .find(|x| x.id == "tubitak-sir-secure-flash")
        .expect("tubitak-sir-secure-flash profile present");
    assert_eq!(sir.display_name, "TÜBİTAK SIR Secure Flash");
    assert_eq!(sir.candidate_identifiers.len(), 9);
    assert!(sir.candidate_identifiers.iter().all(|c| !c.promoted));

    let aselsan = m
        .manufacturers
        .iter()
        .find(|x| x.id == "aselsan")
        .expect("aselsan profile present");
    assert_eq!(aselsan.display_name, "ASELSAN");
    assert!(!aselsan.enforceable);

    // Reset mock PnP problem_code before switching to DefaultAllow.
    {
        let mut s = r._inv.0.lock().unwrap();
        for d in &mut s.devices {
            if d.instance_id.contains("SANDISK_UASP_01") || d.instance_id.contains("UNKNOWN_USB_01")
            {
                d.problem_code = None;
                if d.class_name.as_deref() == Some("DiskDrive") {
                    d.service = Some("disk".into());
                    if d.instance_id.contains("SANDISK_UASP_01") {
                        d.drive_letters = vec!["G:".into()];
                        d.volume_paths = vec!["G:\\".into()];
                    }
                } else if d.instance_id.contains("SANDISK_UASP_01") {
                    d.service = Some("UASPStor".into());
                } else if d.instance_id.contains("UNKNOWN_USB_01") {
                    d.service = Some("USBSTOR".into());
                }
            }
        }
    }
    for id in &blocked_disk_ids {
        r.pol.set_denial(id, false);
    }
    r.service.refresh_inventory().unwrap();

    let v2 = m.policy_version;
    let ResponseBody::BulkApplyResult(switch_res) = r
        .service
        .handle(
            &Request::SetEnforcementMode {
                mode: PolicyEnforcementMode::DefaultAllow,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: v2,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(
        switch_res.status,
        AuthoritativePolicyStatus::AppliedToWindows
    );
    let switch_plan = switch_res.windows_plan.as_ref().unwrap();
    assert!(switch_plan.verification.policy_readback_ok);
    assert!(!switch_plan.verification.device_enforcement_verified);
    let allow_spec = r.gpo.applied_specs.lock().unwrap().last().cloned().unwrap();
    assert!(
        allow_spec.deny_device_classes.is_empty(),
        "DefaultAllow must remove DiskDrive class deny rule"
    );
}

#[test]
fn verify_brand_hardware_id_and_bulk_preview_conflicts() {
    let r = rig();

    // Generic / wildcard hardware IDs must be rejected cleanly.
    for bad in [
        "USB\\VID_1234*",
        "USBSTOR\\GenDisk",
        "GenDisk",
        "USB\\Class_08&SubClass_06",
    ] {
        let err = r
            .service
            .handle(
                &Request::VerifyBrandHardwareId {
                    brand_id: "vendorc".into(),
                    hardware_id: bad.into(),
                    source: "lab inspection".into(),
                },
                &admin(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err.code,
                ErrorCode::ValidationFailed | ErrorCode::InvalidRequest
            ),
            "expected rejection for {bad}, got {err:?}"
        );
    }

    // Valid observed ID is accepted and promotes verification.
    let ResponseBody::Mutation(mut_res) = r
        .service
        .handle(
            &Request::VerifyBrandHardwareId {
                brand_id: "tubitak".into(),
                hardware_id: "USB\\VID_1234&PID_ABCD".into(),
                source: "VM hardware test".into(),
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(mut_res.policy_version >= 2);

    // Selecting an unverified brand (ASELSAN) in DefaultDeny preview emits conflict + unverified warnings.
    let ResponseBody::BulkPreview(prev) = r
        .service
        .handle(
            &Request::PreviewBulkManufacturers {
                action: BulkManufacturerAction::DefaultDenySelected,
                selected_brand_ids: vec!["aselsan".into()],
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(
        prev.enforcement_mode_after,
        PolicyEnforcementMode::DefaultDeny
    );
    assert!(
        prev.unverified_selected_brands
            .iter()
            .any(|b| b.contains("aselsan") || b.contains("ASELSAN")),
        "expected unverified brand warning for aselsan: {:?}",
        prev.unverified_selected_brands
    );
}

#[test]
fn gpo_write_failure_and_readback_mismatch_trigger_automatic_rollback() {
    let r = rig();
    let v1 = policy_version(&r);

    // Establish a clean verified baseline first (Kingston allowed, DefaultDeny).
    let ResponseBody::BulkApplyResult(ok_res) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(ok_res.status, AuthoritativePolicyStatus::AppliedToWindows);
    let ok_plan = ok_res.windows_plan.as_ref().unwrap();
    assert!(ok_plan.verification.policy_readback_ok);
    assert!(!ok_plan.verification.device_enforcement_verified);
    let baseline_gpo = r.pol.0.lock().unwrap().clone();

    // Case 1: Simulated GPO write failure during SanDisk allow update -> must roll back GPO snapshot.
    *r.gpo.fail_next_write.lock().unwrap() = true;
    let v2 = policy_version(&r);
    let ResponseBody::BulkApplyResult(fail_res) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into(), "sandisk".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v2,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        fail_res.rollback_performed,
        "expected rollback on write error: {fail_res:?}"
    );
    assert!(
        matches!(
            fail_res.status,
            AuthoritativePolicyStatus::RollbackRequired | AuthoritativePolicyStatus::Error
        ),
        "{fail_res:?}"
    );
    assert!(fail_res.error_detail.is_some());
    assert_eq!(*r.pol.0.lock().unwrap(), baseline_gpo);

    // Case 2: Simulated GPO readback mismatch -> must roll back GPO snapshot and record audit event.
    *r.gpo.corrupt_next_readback.lock().unwrap() = true;
    let v3 = policy_version(&r);
    let ResponseBody::BulkApplyResult(mismatch_res) = r
        .service
        .handle(
            &Request::SetEnforcementMode {
                mode: PolicyEnforcementMode::DefaultAllow,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v3,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        mismatch_res.rollback_performed,
        "expected rollback on readback mismatch: {mismatch_res:?}"
    );
    assert!(mismatch_res.error_detail.is_some());
    assert_eq!(*r.pol.0.lock().unwrap(), baseline_gpo);

    let ResponseBody::Events(events) = r
        .service
        .handle(
            &Request::ListEvents {
                query: EventQuery {
                    kind: Some("compound_enforcement_rollback_triggered".into()),
                    limit: Some(10),
                    ..EventQuery::default()
                },
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        events.len() >= 2,
        "expected audit events for both rollback recoveries, got {}",
        events.len()
    );
}

#[test]
fn problem_code_1_never_triggers_blocked_verified_and_recover_targets_usb_only() {
    let r = rig();
    let v = policy_version(&r);

    // Apply DefaultDeny with only Kingston allowed -> UNKNOWN_USB_01 (problem_code: 1) has policy match.
    r.service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v,
            },
            &admin(),
        )
        .unwrap();

    // CM_PROB_NOT_CONFIGURED (1) MUST NOT emit a verified denial notification or denial_observed event.
    let ResponseBody::NotificationFeed(feed) = r
        .service
        .handle(
            &Request::GetNotificationFeed {
                after_event_id: None,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert_ne!(
        feed_kind(&feed, "UNKNOWN_USB_01"),
        Some("blocked_verified"),
        "CM_PROB_NOT_CONFIGURED (1) must NEVER emit blocked_verified notification"
    );

    let ResponseBody::Events(denials) = r
        .service
        .handle(
            &Request::ListEvents {
                query: EventQuery {
                    kind: Some("windows_install_denied_observed".into()),
                    limit: Some(20),
                    ..EventQuery::default()
                },
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        denials.is_empty(),
        "Code 1 must not trigger windows_install_denied_observed: {denials:?}"
    );

    // Verify DeviceView enrichment carries hardware_ids, bus_type, volume_paths, drive_letters, problem_code.
    let ResponseBody::Devices(devs) = r
        .service
        .handle(
            &Request::ListDevices {
                include_absent: false,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    let nvme = devs.iter().find(|d| d.display_id.contains("NVME")).unwrap();
    let kingston = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0951:1666"))
        .unwrap();
    let sandisk = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0781:55A3"))
        .unwrap();

    assert_eq!(nvme.is_system_disk, Some(true));
    assert_eq!(kingston.drive_letters, vec!["E:".to_owned()]);
    assert_eq!(sandisk.drive_letters, vec!["G:".to_owned()]);
    assert!(
        sandisk
            .hardware_ids
            .iter()
            .any(|h| h.contains("SanDisk_3.2Gen1"))
    );

    // RecoverDevice must refuse internal NVMe disk, and accept both BOT Kingston & UASP SanDisk.
    let nvme_err = r
        .service
        .handle(
            &Request::RecoverDevice {
                device_key: nvme.device_key.clone(),
            },
            &admin(),
        )
        .unwrap_err();
    assert_eq!(nvme_err.code, ErrorCode::ValidationFailed);

    r.service
        .handle(
            &Request::RecoverDevice {
                device_key: kingston.device_key.clone(),
            },
            &admin(),
        )
        .unwrap();
    r.service
        .handle(
            &Request::RecoverDevice {
                device_key: sandisk.device_key.clone(),
            },
            &admin(),
        )
        .unwrap();

    let restarted = r.gpo.restarted.lock().unwrap().clone();
    assert!(!restarted.is_empty());
    assert!(
        restarted
            .iter()
            .all(|(id, usb)| *usb && !id.contains("NVME"))
    );
}

fn feed_kind<'a>(feed: &'a NotificationFeedView, needle: &str) -> Option<&'a str> {
    feed.items
        .iter()
        .find(|i| {
            i.title_tr.contains(needle) || i.body_tr.contains(needle) || i.body_en.contains(needle)
        })
        .map(|i| i.category.as_str())
}

#[test]
fn apply_compound_and_device_block_never_trigger_automatic_pnp_restart_and_verify_readback() {
    let r = rig();
    let v1 = policy_version(&r);

    // 1. Apply DefaultDeny compound allowlist (Kingston allowed, SanDisk/Unknown denied).
    let ResponseBody::BulkApplyResult(apply1) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(!apply1.rollback_performed);
    assert!(
        r.gpo.restarted.lock().unwrap().is_empty(),
        "Applying policy must NEVER trigger automatic PnP device teardown/restart"
    );
    let baseline_gpo = r.pol.0.lock().unwrap().clone();

    let ResponseBody::Dashboard(dash1) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert_eq!(dash1.approved_policy_version, Some(apply1.policy_version));

    // 2. Retroactive flag drift on GPO readback MUST fail validation and roll back automatically.
    *r.gpo.corrupt_next_retroactive_flag.lock().unwrap() = true;
    let v2 = policy_version(&r);
    let ResponseBody::BulkApplyResult(flag_rb) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into(), "sandisk".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: v2,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(flag_rb.rollback_performed);
    assert_eq!(
        *r.pol.0.lock().unwrap(),
        baseline_gpo,
        "GPO must roll back cleanly when DenyDeviceIDsRetroactive/DenyInstanceIDsRetroactive drifts"
    );

    // 3. ApplyDeviceBlock must perform readback check, save ApprovedPolicyRecord, and NEVER restart PnP.
    let ResponseBody::Devices(devs) = r
        .service
        .handle(
            &Request::ListDevices {
                include_absent: false,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    let sandisk = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0781:55A3"))
        .unwrap();
    let kingston = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0951:1666"))
        .unwrap();

    r.service
        .handle(
            &Request::ApplyDeviceBlock {
                session_id: None,
                device_key: Some(sandisk.device_key.clone()),
                retroactive: true,
            },
            &admin(),
        )
        .unwrap();
    assert!(
        r.gpo.restarted.lock().unwrap().is_empty(),
        "ApplyDeviceBlock must NEVER trigger automatic PnP teardown/restart"
    );
    let post_block_gpo = r.pol.0.lock().unwrap().clone();
    let ResponseBody::Dashboard(dash2) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(
        dash2.approved_policy_version.unwrap() > apply1.policy_version,
        "ApplyDeviceBlock must persist ApprovedPolicyRecord"
    );

    // 4. Readback failure during ApplyDeviceBlock MUST roll back GPO snapshot and return error.
    *r.gpo.corrupt_next_readback.lock().unwrap() = true;
    let err = r
        .service
        .handle(
            &Request::ApplyDeviceBlock {
                session_id: None,
                device_key: Some(kingston.device_key.clone()),
                retroactive: true,
            },
            &admin(),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert_eq!(
        *r.pol.0.lock().unwrap(),
        post_block_gpo,
        "ApplyDeviceBlock readback mismatch must roll back GPO snapshot"
    );
    assert!(r.gpo.restarted.lock().unwrap().is_empty());
}

#[test]
fn v122_lossless_snapshot_preserves_custom_types_on_apply_failure_and_manual_rollback() {
    let r = rig();
    let custom_subkey = format!(r"{RESTRICTIONS_KEY}\CustomVendorKey");
    let pre_existing = PolicySnapshot::default()
        .with(
            RESTRICTIONS_KEY,
            "CustomExpand",
            RegData::Sz("%SystemRoot%\\bin".into()),
        )
        .with_value_type(RESTRICTIONS_KEY, "CustomExpand", 2)
        .with(
            RESTRICTIONS_KEY,
            "CustomMulti",
            RegData::MultiSz(vec!["alpha".into(), "beta".into()]),
        )
        .with(
            RESTRICTIONS_KEY,
            "CustomBinary",
            RegData::Other {
                reg_type: 3,
                bytes: 4,
                raw_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            },
        )
        .with(&custom_subkey, "VendorTag", RegData::Dword(7));
    *r.pol.0.lock().unwrap() = pre_existing.clone();

    let v1 = policy_version(&r);
    let ResponseBody::BulkApplyResult(apply1) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!("expected BulkApplyResult");
    };
    assert!(!apply1.rollback_performed);

    let after_apply1 = r.pol.0.lock().unwrap().clone();
    assert_eq!(
        after_apply1
            .value_types
            .get(&rustward_enforcement::policy_state::ValueRef::new(
                RESTRICTIONS_KEY,
                "CustomExpand",
            )),
        Some(&2)
    );
    assert_eq!(
        after_apply1
            .values
            .get(&rustward_enforcement::policy_state::ValueRef::new(
                &custom_subkey,
                "VendorTag",
            )),
        Some(&RegData::Dword(7))
    );

    // Dirty partial failure during second apply MUST call restore_policy_snapshot and restore after_apply1 losslessly.
    *r.gpo.fail_next_write.lock().unwrap() = true;
    *r.gpo.dirty_before_fail_write.lock().unwrap() = true;
    let v2 = policy_version(&r);
    let ResponseBody::BulkApplyResult(fail_res) = r
        .service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into(), "sandisk".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: false,
                expected_policy_version: v2,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!("expected BulkApplyResult");
    };
    assert!(fail_res.rollback_performed);
    assert!(!r.gpo.restore_snapshot_calls.lock().unwrap().is_empty());
    assert_eq!(*r.pol.0.lock().unwrap(), after_apply1);

    // Manual compound rollback MUST restore pre-RustWard baseline snapshot losslessly (including REG_EXPAND_SZ, MULTI_SZ, REG_BINARY, custom subkey).
    r.service
        .handle(&Request::RollbackCompoundPolicy, &admin())
        .unwrap();
    assert_eq!(*r.pol.0.lock().unwrap(), pre_existing);
}

#[test]
fn v122_precapture_read_error_and_unsupported_os_fail_closed_before_gpo_write() {
    let r = rig();
    r.pol
        .set_read_errors(vec!["HKLM read access denied".into()]);

    let v1 = policy_version(&r);
    let apply_err = r
        .service
        .handle(
            &Request::ApplyCompoundPolicy {
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap_err();
    assert!(
        matches!(
            apply_err.code,
            ErrorCode::Unavailable
                | ErrorCode::Internal
                | ErrorCode::Conflict
                | ErrorCode::ValidationFailed
        ),
        "expected fail-closed error on read_errors: {apply_err:?}"
    );
    assert!(r.gpo.applied_specs.lock().unwrap().is_empty());

    let ResponseBody::Devices(devs) = r
        .service
        .handle(
            &Request::ListDevices {
                include_absent: false,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    let sandisk = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0781:55A3"))
        .unwrap();
    let blk_err = r
        .service
        .handle(
            &Request::ApplyDeviceBlock {
                session_id: None,
                device_key: Some(sandisk.device_key.clone()),
                retroactive: true,
            },
            &admin(),
        )
        .unwrap_err();
    assert!(
        matches!(
            blk_err.code,
            ErrorCode::Unavailable | ErrorCode::Internal | ErrorCode::ValidationFailed
        ),
        "{blk_err:?}"
    );
    let rb_err = r
        .service
        .handle(&Request::RollbackCompoundPolicy, &admin())
        .unwrap_err();
    assert!(
        matches!(rb_err.code, ErrorCode::Unavailable | ErrorCode::Internal),
        "{rb_err:?}"
    );
    assert!(r.gpo.applied_specs.lock().unwrap().is_empty());

    // Clear read_errors; Windows 10 Home (product_type 0x65) must fail closed before GPO write.
    r.pol.set_read_errors(Vec::new());
    r.pol.set_os(OsFacts {
        is_windows: true,
        major: Some(10),
        minor: Some(0),
        build: Some(19045),
        ubr: Some(5000),
        product_type: Some(0x65),
    });
    let home_err = r
        .service
        .handle(
            &Request::ApplyCompoundPolicy {
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap_err();
    assert_eq!(home_err.code, ErrorCode::ValidationFailed);
    assert!(r.gpo.applied_specs.lock().unwrap().is_empty());

    // Build 17763 Pro with UBR < 2145 must fail closed before GPO write.
    r.pol.set_os(OsFacts {
        is_windows: true,
        major: Some(10),
        minor: Some(0),
        build: Some(17763),
        ubr: Some(100),
        product_type: Some(0x30),
    });
    let ubr_err = r
        .service
        .handle(
            &Request::ApplyCompoundPolicy {
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap_err();
    assert_eq!(ubr_err.code, ErrorCode::ValidationFailed);
    assert!(r.gpo.applied_specs.lock().unwrap().is_empty());

    // Build 17763 Pro with UBR >= 2145 succeeds.
    r.pol.set_os(OsFacts {
        is_windows: true,
        major: Some(10),
        minor: Some(0),
        build: Some(17763),
        ubr: Some(2145),
        product_type: Some(0x30),
    });
    r.service
        .handle(
            &Request::ApplyCompoundPolicy {
                retroactive: false,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap();
    assert_eq!(r.gpo.applied_specs.lock().unwrap().len(), 1);
}

#[test]
fn v122_unblocking_device_updates_approved_record_so_reconcile_startup_does_not_reblock() {
    let r = rig();
    let ResponseBody::Devices(devs) = r
        .service
        .handle(
            &Request::ListDevices {
                include_absent: false,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    let sandisk = devs
        .iter()
        .find(|d| d.usb_vid_pid.as_deref() == Some("0781:55A3"))
        .unwrap();

    r.service
        .handle(
            &Request::ApplyDeviceBlock {
                session_id: None,
                device_key: Some(sandisk.device_key.clone()),
                retroactive: true,
            },
            &admin(),
        )
        .unwrap();
    let has_sandisk_deny = |snap: &PolicySnapshot| {
        snap.values.iter().any(|(vr, val)| {
            (vr.key.ends_with("DENYDEVICEIDS") || vr.key.ends_with("DENYINSTANCEIDS"))
                && matches!(val, RegData::Sz(s) if s.to_ascii_uppercase().contains("SANDISK"))
        })
    };
    let blocked_snap = r.pol.0.lock().unwrap().clone();
    assert!(
        has_sandisk_deny(&blocked_snap),
        "expected SanDisk deny rule in GPO"
    );

    // Admin unblocks SanDisk; ApprovedPolicyRecord must update so reconcile_startup() never re-blocks it.
    r.service
        .handle(
            &Request::RestoreDevicePolicy {
                session_id: None,
                device_key: Some(sandisk.device_key.clone()),
            },
            &admin(),
        )
        .unwrap();
    let post_unblock = r.pol.0.lock().unwrap().clone();
    assert!(
        !has_sandisk_deny(&post_unblock),
        "expected SanDisk removed from GPO denies after RestoreDevicePolicy"
    );

    let reconcile_msg = r.service.reconcile_startup().unwrap();
    assert!(
        !has_sandisk_deny(&r.pol.0.lock().unwrap()),
        "reconcile_startup must NEVER re-block an unblocked device ({reconcile_msg})"
    );
}

#[test]
fn v122_code28_with_active_service_or_volume_or_missing_setupapi_never_claims_verified() {
    let r = rig();
    let v1 = policy_version(&r);
    r.service
        .handle(
            &Request::ApplyAllowlistSelection {
                allowed_brand_ids: vec!["kingston".into()],
                default_deny_mode: true,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: v1,
            },
            &admin(),
        )
        .unwrap();

    // Case A: Code 28 set, SetupAPI denial recorded, but DiskDrive service still active ("disk").
    let mut disk_ids = Vec::new();
    {
        let mut s = r._inv.0.lock().unwrap();
        for d in &mut s.devices {
            if d.instance_id.contains("SANDISK_UASP_01") || d.instance_id.contains("UNKNOWN_USB_01")
            {
                d.problem_code = Some(28);
                if d.class_name.as_deref() == Some("DiskDrive") {
                    disk_ids.push(d.instance_id.clone());
                }
            }
        }
    }
    for id in &disk_ids {
        r.pol.set_denial(id, true);
    }
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Dashboard(dash_a) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(!dash_a.protection_verified);

    // Case B: service cleared to None, but SanDisk still reports drive_letters = ["G:"].
    {
        let mut s = r._inv.0.lock().unwrap();
        for d in &mut s.devices {
            if d.instance_id.contains("SANDISK_UASP_01") || d.instance_id.contains("UNKNOWN_USB_01")
            {
                d.service = None;
            }
        }
    }
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Dashboard(dash_b) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(!dash_b.protection_verified);

    // Case C: drive letters & volume paths cleared, but setupapi_log_readable == false.
    {
        let mut s = r._inv.0.lock().unwrap();
        for d in &mut s.devices {
            if d.instance_id.contains("SANDISK_UASP_01") || d.instance_id.contains("UNKNOWN_USB_01")
            {
                d.drive_letters.clear();
                d.volume_paths.clear();
            }
        }
    }
    r.pol.set_setupapi_readable(false);
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Manufacturers(m_c) = r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert_ne!(
        m_c.authoritative_status,
        AuthoritativePolicyStatus::VerifiedInWindows
    );
    let ResponseBody::Dashboard(dash_c) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(!dash_c.protection_verified);

    // Case D: SetupAPI log readable + active 0xE0000248 denials + no disk service/volume => VerifiedInWindows.
    r.pol.set_setupapi_readable(true);
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Manufacturers(m_d) = r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(
        m_d.authoritative_status,
        AuthoritativePolicyStatus::VerifiedInWindows
    );
    let ResponseBody::Dashboard(dash_d) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(dash_d.protection_verified);

    // Case E: Live scan did NOT include non-present devices (includes_non_present = false) =>
    // DefaultDeny must report coverage gap (`protection_partial`) and NEVER VerifiedInWindows.
    {
        let mut s = r._inv.0.lock().unwrap();
        if let rustward_core::device::SnapshotSource::Live {
            includes_non_present,
            ..
        } = &mut s.source
        {
            *includes_non_present = false;
        }
    }
    r.service.refresh_inventory().unwrap();
    let ResponseBody::Manufacturers(m_e) = r
        .service
        .handle(&Request::ListManufacturers, &admin())
        .unwrap()
    else {
        panic!();
    };
    assert_ne!(
        m_e.authoritative_status,
        AuthoritativePolicyStatus::VerifiedInWindows
    );
    let ResponseBody::Dashboard(dash_e) =
        r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(!dash_e.protection_verified);
    assert_eq!(dash_e.protection_category, "protection_partial");
}

#[test]
fn v122_external_denial_without_rustward_gpo_reports_honest_external_stage_and_telemetry() {
    let r = rig();
    // Pre-existing/external Code 28 denial on Kingston while RustWard GPO Restrictions key is empty.
    let kingston_inst = {
        let mut s = r._inv.0.lock().unwrap();
        let d = s
            .devices
            .iter_mut()
            .find(|d| d.instance_id.starts_with("USBSTOR\\DISK&VEN_KINGSTON"))
            .unwrap();
        d.problem_code = Some(28);
        d.service = None;
        d.drive_letters.clear();
        d.volume_paths.clear();
        d.instance_id.clone()
    };
    r.pol.set_denial(&kingston_inst, true);
    r.service.refresh_inventory().unwrap();

    let ResponseBody::Dashboard(dash) = r.service.handle(&Request::GetDashboard, &admin()).unwrap()
    else {
        panic!();
    };
    assert!(!dash.protection_verified);
    assert_eq!(dash.protection_category, "external_denial_observed");
    assert!(dash.verification.external_denial_observed);
    assert_eq!(dash.verification.stage_code, "external_denial_observed");
    assert!(!dash.verification.policy_planned);
    assert!(!dash.verification.policy_written);
    assert!(!dash.verification.policy_readback_ok);
    assert!(!dash.verification.device_enforcement_verified);
    assert!(!dash.verification.enforcement_partial_or_unverified);
}

#[test]
fn v12_partial_brand_default_deny_and_startup_hydration_and_db_restart() {
    struct TempDbDir(std::path::PathBuf);
    impl TempDbDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "rustward-v12-hydration-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDbDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir = TempDbDir::new("partial-startup");
    let db_path = dir.0.join("rustward.db");
    let clk = Arc::new(ManualClock::new(1_795_000_000_000));
    let inv = Inv(Arc::new(Mutex::new(
        DeviceSnapshot::from_json(MIXED_USB_AND_INTERNAL_SNAPSHOT).unwrap(),
    )));
    let pol = Pol::new(Arc::new(Mutex::new(PolicySnapshot::default())));
    let gpo = Arc::new(FaultableMockGpo::new(Arc::clone(&pol.0)));
    let gpo_dyn: Arc<dyn GpoBackend> = gpo.clone();

    // 1. Configure DefaultDeny + allow Samsung (Partial offline brand) + allow ASELSAN (empty HWIDs)
    {
        let store = Store::open(&db_path, clk.clone()).unwrap();
        let service = AppService::new(
            store,
            clk.clone(),
            Box::new(inv.clone()),
            AppConfig {
                backend: BackendKind::WindowsService,
                allow_synthetic: false,
                backup_dir: None,
                database_location: "temp".into(),
                app_version: "1.2.3-test".into(),
            },
            &default_policy_state().unwrap(),
        )
        .unwrap()
        .with_policy_source(Box::new(pol.clone()))
        .with_gpo_backend(gpo_dyn.clone());
        service.refresh_inventory().unwrap();

        let current_ver = || match service
            .handle(&Request::ListManufacturers, &admin())
            .unwrap()
        {
            ResponseBody::Manufacturers(m) => m.policy_version,
            other => panic!("{other:?}"),
        };
        let _ = service.handle(
            &Request::SetEnforcementMode {
                mode: PolicyEnforcementMode::DefaultDeny,
                apply_to_windows: false,
                retroactive: true,
                expected_policy_version: current_ver(),
            },
            &admin(),
        );
        service
            .handle(
                &Request::ApplyAllowlistSelection {
                    allowed_brand_ids: vec!["samsung".into(), "aselsan".into()],
                    default_deny_mode: true,
                    apply_to_windows: false,
                    retroactive: true,
                    expected_policy_version: current_ver(),
                },
                &admin(),
            )
            .unwrap();

        let ResponseBody::BulkPreview(preview) = service
            .handle(
                &Request::PreviewBulkManufacturers {
                    action: BulkManufacturerAction::DefaultDenySelected,
                    selected_brand_ids: vec!["samsung".into(), "aselsan".into()],
                },
                &admin(),
            )
            .unwrap()
        else {
            panic!();
        };

        // Samsung has catalog hardware IDs so it MUST NOT emit a false "not auto-promoted" warning,
        // whereas ASELSAN has empty identifiers and MUST warn.
        let joined_en = preview.warnings_en.join(" | ");
        assert!(
            !joined_en.contains("Samsung"),
            "Samsung should not trigger false unverified warning: {joined_en}"
        );
        assert!(
            joined_en.contains("ASELSAN"),
            "ASELSAN empty identifiers should warn: {joined_en}"
        );

        let ResponseBody::CompoundPolicyPlan(plan) = service
            .handle(&Request::GetCompoundPolicyPlan, &admin())
            .unwrap()
        else {
            panic!();
        };
        assert!(
            plan.compiled
                .allow_hardware_ids
                .contains(&"USBSTOR\\DISKSAMSUNG_".to_string())
        );
        assert!(
            plan.compiled
                .allow_hardware_ids
                .contains(&"SCSI\\DISKSAMSUNG_".to_string())
        );
        // Rejecting Kingston/SanDisk/Toshiba etc. under DefaultDeny keeps their IDs in deny list.
        assert!(
            plan.compiled
                .deny_hardware_ids
                .contains(&"USBSTOR\\DISKTOSHIBA_".to_string())
        );
    }

    // 2. Restart from persisted DB with NO user-initiated UI click (`reconcile_startup` + `refresh_inventory`):
    //    devices + manufacturer policy state + connected telemetry hydrate immediately on startup.
    let reopened = Store::open(&db_path, clk.clone()).unwrap();
    let active = reopened.active_policy().unwrap().unwrap();
    assert_eq!(
        active.state.policy.enforcement_mode,
        PolicyEnforcementMode::DefaultDeny
    );
    assert!(
        active
            .state
            .policy
            .allowed_brands
            .iter()
            .any(|b| b.brand_id == "samsung" && b.enabled)
    );

    let restarted = AppService::new(
        reopened,
        clk,
        Box::new(inv),
        AppConfig {
            backend: BackendKind::WindowsService,
            allow_synthetic: false,
            backup_dir: None,
            database_location: "temp".into(),
            app_version: "1.2.3-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_policy_source(Box::new(pol))
    .with_gpo_backend(gpo_dyn);

    // Match scm.rs / console startup sequence:
    let _ = restarted.reconcile_startup();
    restarted.refresh_inventory().unwrap();

    let ResponseBody::Devices(devs) = restarted
        .handle(
            &Request::ListDevices {
                include_absent: true,
            },
            &admin(),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        devs.iter()
            .any(|d| d.matched_brand.as_deref() == Some("sandisk") && d.present),
        "SanDisk UASP device must be hydrated at startup before any button click"
    );
    assert!(
        devs.iter()
            .any(|d| d.matched_brand.as_deref() == Some("kingston") && d.present),
        "Kingston USBSTOR device must be hydrated at startup before any button click"
    );

    let ResponseBody::CompoundPolicyPlan(plan2) = restarted
        .handle(&Request::GetCompoundPolicyPlan, &admin())
        .unwrap()
    else {
        panic!();
    };
    let samsung_view = plan2
        .manufacturers
        .iter()
        .find(|m| m.brand_id == "samsung")
        .unwrap();
    assert!(
        plan2
            .compiled
            .allow_hardware_ids
            .contains(&"USBSTOR\\DISKSAMSUNG_".to_string())
    );
    assert!(!samsung_view.hardware_ids.is_empty());
}
