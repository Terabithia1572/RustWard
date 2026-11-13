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
use rustward_enforcement::policy_inspect::CapturedPolicy;
use rustward_enforcement::policy_state::{PolicySnapshot, RegData};
use rustward_ipc::messages::{
    AccessLevel, AuthoritativePolicyStatus, EventQuery, NotificationFeedView, Request,
    ResponseBody,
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
    "includes_non_present": false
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

#[derive(Clone)]
struct Pol(Arc<Mutex<PolicySnapshot>>);
impl PolicySource for Pol {
    fn capture(&self, now_ms: i64) -> Result<CapturedPolicy, String> {
        let values = self.0.lock().unwrap().clone();
        Ok(CapturedPolicy {
            captured_ms: now_ms,
            key_present: !values.values.is_empty(),
            values,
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
    corrupt_next_readback: Mutex<bool>,
}

impl FaultableMockGpo {
    fn new(pol: Arc<Mutex<PolicySnapshot>>) -> Self {
        Self {
            pol,
            ..Self::default()
        }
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
        let mut snap = PolicySnapshot::default();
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
                    RegData::Dword(if spec.deny_device_ids_retroactive { 1 } else { 0 }),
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
    let pol = Pol(Arc::new(Mutex::new(PolicySnapshot::default())));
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
    assert_eq!(res.status, AuthoritativePolicyStatus::VerifiedInWindows);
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
        AuthoritativePolicyStatus::VerifiedInWindows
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
    assert_eq!(switch_res.status, AuthoritativePolicyStatus::VerifiedInWindows);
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
    assert_eq!(prev.enforcement_mode_after, PolicyEnforcementMode::DefaultDeny);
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
    assert_eq!(ok_res.status, AuthoritativePolicyStatus::VerifiedInWindows);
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
    assert!(fail_res.rollback_performed, "expected rollback on write error: {fail_res:?}");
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
    let kingston = devs.iter().find(|d| d.usb_vid_pid.as_deref() == Some("0951:1666")).unwrap();
    let sandisk = devs.iter().find(|d| d.usb_vid_pid.as_deref() == Some("0781:55A3")).unwrap();

    assert_eq!(nvme.is_system_disk, Some(true));
    assert_eq!(kingston.drive_letters, vec!["E:".to_owned()]);
    assert_eq!(sandisk.drive_letters, vec!["G:".to_owned()]);
    assert!(sandisk.hardware_ids.iter().any(|h| h.contains("SanDisk_3.2Gen1")));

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
    assert!(restarted.iter().all(|(id, usb)| *usb && !id.contains("NVME")));
}

fn feed_kind<'a>(feed: &'a NotificationFeedView, needle: &str) -> Option<&'a str> {
    feed.items
        .iter()
        .find(|i| i.title_tr.contains(needle) || i.body_tr.contains(needle) || i.body_en.contains(needle))
        .map(|i| i.category.as_str())
}
