//! Comprehensive V1.1 enterprise security, policy persistence/reconciliation,
//! bulk operations, exit authorization, notifications, auditing, About metadata,
//! and accurate dashboard protection tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use rustward_app::{
    AppConfig, AppService, BackendKind, GpoBackend, InventorySource, PolicySource,
    default_policy_state,
};
use rustward_core::catalog::{BrandIdentifier, IdentifierKind, Verification};
use rustward_core::device::DeviceSnapshot;
use rustward_core::policy_edit::{BulkManufacturerAction, ManufacturerInput};
use rustward_enforcement::device_install::RESTRICTIONS_KEY;
use rustward_enforcement::policy_inspect::CapturedPolicy;
use rustward_enforcement::policy_state::{PolicySnapshot, RegData};
use rustward_ipc::messages::{
    AccessLevel, EventQuery, ExportFormat, Request, ResponseBody, SettingsView,
};
use rustward_ipc::rpc::Handler;
use rustward_ipc::{ClientIdentity, ErrorCode, IdentitySource};
use rustward_storage::{Clock, ManualClock, Store};

const OBSERVED: &str = include_str!("../../../tests/fixtures/vm-observed-usb-2026-11-07.json");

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
        "test_double"
    }
}

#[derive(Clone)]
struct MockGpo {
    pol: Arc<Mutex<PolicySnapshot>>,
    apply_calls: Arc<Mutex<usize>>,
    rollback_calls: Arc<Mutex<usize>>,
    restarted_instances: Arc<Mutex<Vec<String>>>,
    /// The rollback call fails.
    fail_restore: Arc<Mutex<bool>>,
    /// Writes report success but do not reach Windows.
    drop_writes: Arc<Mutex<bool>>,
}

impl MockGpo {
    fn new(pol: Arc<Mutex<PolicySnapshot>>) -> Self {
        Self {
            pol,
            apply_calls: Arc::new(Mutex::new(0)),
            rollback_calls: Arc::new(Mutex::new(0)),
            restarted_instances: Arc::new(Mutex::new(Vec::new())),
            fail_restore: Arc::new(Mutex::new(false)),
            drop_writes: Arc::new(Mutex::new(false)),
        }
    }

    fn write_entries(
        pol: &Arc<Mutex<PolicySnapshot>>,
        denies: &[String],
        allows: &[String],
        retroactive: bool,
    ) {
        let mut snap = PolicySnapshot::default();
        if !denies.is_empty() {
            snap = snap.with(RESTRICTIONS_KEY, "DenyDeviceIDs", RegData::Dword(1));
            if retroactive {
                snap = snap.with(
                    RESTRICTIONS_KEY,
                    "DenyDeviceIDsRetroactive",
                    RegData::Dword(1),
                );
            }
            let sub = format!("{RESTRICTIONS_KEY}\\DenyDeviceIDs");
            for (idx, val) in denies.iter().enumerate() {
                snap = snap.with(&sub, &(idx + 1).to_string(), RegData::Sz(val.clone()));
            }
        }
        if !allows.is_empty() {
            snap = snap.with(RESTRICTIONS_KEY, "AllowDeviceIDs", RegData::Dword(1));
            let sub = format!("{RESTRICTIONS_KEY}\\AllowDeviceIDs");
            for (idx, val) in allows.iter().enumerate() {
                snap = snap.with(&sub, &(idx + 1).to_string(), RegData::Sz(val.clone()));
            }
        }
        *pol.lock().unwrap() = snap;
    }
}

fn merge_entries(managed: &[String], third_party: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in third_party.iter().chain(managed.iter()) {
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(item))
        {
            out.push(item.clone());
        }
    }
    out
}

impl GpoBackend for MockGpo {
    fn check_capability(&self) -> Result<(), String> {
        Ok(())
    }

    fn apply_compound_policy(
        &self,
        deny_ids: &[String],
        allow_ids: &[String],
        third_party_denies: &[String],
        third_party_allows: &[String],
        retroactive: bool,
    ) -> Result<(), String> {
        *self.apply_calls.lock().unwrap() += 1;
        if *self.drop_writes.lock().unwrap() {
            return Ok(());
        }
        let combined_deny = merge_entries(deny_ids, third_party_denies);
        let combined_allow = merge_entries(allow_ids, third_party_allows);
        Self::write_entries(&self.pol, &combined_deny, &combined_allow, retroactive);
        Ok(())
    }

    fn restore_compound_policy(
        &self,
        third_party_denies: &[String],
        third_party_allows: &[String],
    ) -> Result<(), String> {
        *self.rollback_calls.lock().unwrap() += 1;
        if *self.fail_restore.lock().unwrap() {
            return Err("access denied (test)".into());
        }
        if *self.drop_writes.lock().unwrap() {
            return Ok(());
        }
        Self::write_entries(&self.pol, third_party_denies, third_party_allows, true);
        Ok(())
    }

    fn restart_device_instance(&self, instance_id: &str) -> Result<(), String> {
        self.restarted_instances
            .lock()
            .unwrap()
            .push(instance_id.to_owned());
        Ok(())
    }

    fn trigger_refresh(&self) {}

    fn trigger_rescan(&self) {}
}

fn identity(admin: bool) -> ClientIdentity {
    ClientIdentity {
        account: "PC-SEC\\adminwin".into(),
        sid: None,
        is_administrator: admin,
        elevated: admin,
        source: IdentitySource::Test,
        channel_max_access: if admin {
            AccessLevel::Administrator
        } else {
            AccessLevel::ReadOnly
        },
    }
}

fn win_user_present() -> Option<String> {
    Some("PC-SEC\\yunus".into())
}

fn win_user_ambiguous() -> Option<String> {
    None
}

struct Harness {
    service: AppService,
    db_path: std::path::PathBuf,
    clock: Arc<ManualClock>,
    inv: Inv,
    pol: Pol,
    gpo: Arc<MockGpo>,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "rustward-v11-test-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn harness(name: &str, auth_enforced: bool) -> Harness {
    harness_with(name, auth_enforced, true)
}

/// `automatic`: whether an administrator has already turned automatic
/// application on (stored in settings, the same way the product stores it).
fn harness_with(name: &str, auth_enforced: bool, automatic: bool) -> Harness {
    let dir = TempDir::new(name);
    let db_path = dir.0.join("rustward.db");
    let clock = Arc::new(ManualClock::new(1_794_100_000_000));
    let inv = Inv(Arc::new(Mutex::new(
        DeviceSnapshot::from_json(OBSERVED).unwrap(),
    )));
    let pol = Pol(Arc::new(Mutex::new(PolicySnapshot::default())));
    let gpo = Arc::new(MockGpo::new(Arc::clone(&pol.0)));
    let mut store = Store::open(&db_path, clock.clone()).unwrap();
    if automatic {
        store
            .save_settings(
                &rustward_storage::AppSettings {
                    automatic_application_enabled: true,
                    reconcile_on_startup: true,
                    ..rustward_storage::AppSettings::default()
                },
                "test-setup",
            )
            .unwrap();
    }
    let service = AppService::new(
        store,
        clock.clone(),
        Box::new(inv.clone()),
        AppConfig {
            backend: BackendKind::WindowsService,
            allow_synthetic: false,
            backup_dir: Some(dir.0.join("backups")),
            database_location: "program_data".into(),
            app_version: "1.1.0-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_policy_source(Box::new(pol.clone()))
    .with_gpo_backend(gpo.clone())
    .with_windows_user_resolver(win_user_present)
    .with_app_auth(auth_enforced);
    Harness {
        service,
        db_path,
        clock,
        inv,
        pol,
        gpo,
        _dir: dir,
    }
}

fn setup_admin_session(service: &AppService) -> (String, String) {
    let ResponseBody::Login(login) = service
        .handle_with_token(
            &Request::SetupInitialAdmin {
                username: "secadmin".into(),
                display_name: "Güvenlik Yöneticisi".into(),
                password: "Strong!Admin#2026".into(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    else {
        panic!("expected login response");
    };
    (
        login.session_token,
        login.recovery_key_once.expect("initial recovery key once"),
    )
}

#[test]
fn phase7_8_mandatory_first_setup_auth_rbac_lockout_recovery_and_exit() {
    let h = harness("phase7-8", true);

    // 1. Fresh DB requires initial setup and blocks all operational endpoints fail-closed.
    let ResponseBody::AuthStatus(st) = h
        .service
        .handle_with_token(&Request::GetAuthStatus, &identity(true), None)
        .unwrap()
    else {
        panic!();
    };
    assert!(st.setup_required);
    assert!(st.auth_enforced);
    assert!(!st.authenticated);

    let err = h
        .service
        .handle_with_token(&Request::GetDashboard, &identity(true), None)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthorized);

    // Standard non-admin Windows token cannot perform initial admin creation.
    let err = h
        .service
        .handle_with_token(
            &Request::SetupInitialAdmin {
                username: "secadmin".into(),
                display_name: "Admin".into(),
                password: "Strong!Admin#2026".into(),
            },
            &identity(false),
            None,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthorized);

    // Weak passwords must be rejected before setup succeeds.
    for weak in ["123456", "admin", "password", "short1!"] {
        let err = h
            .service
            .handle_with_token(
                &Request::SetupInitialAdmin {
                    username: "secadmin".into(),
                    display_name: "Admin".into(),
                    password: weak.into(),
                },
                &identity(true),
                None,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed, "weak={weak}");
    }

    // 2. Valid initial admin setup returns token + one-time recovery key; second attempt conflicts.
    let (admin_token, recovery_key_1) = setup_admin_session(&h.service);
    assert!(recovery_key_1.starts_with("RWREC-"));

    let conflict = h
        .service
        .handle_with_token(
            &Request::SetupInitialAdmin {
                username: "otheradmin".into(),
                display_name: "Other".into(),
                password: "Strong!Admin#2026".into(),
            },
            &identity(true),
            None,
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::Conflict);

    // 3. Create read_only operator; verify strict backend RBAC even on admin IPC identity.
    h.service
        .handle_with_token(
            &Request::CreateAppUser {
                username: "auditor1".into(),
                display_name: "Salt Okunur Denetçi".into(),
                role: "read_only".into(),
                password: "Auditor!Pass2026".into(),
            },
            &identity(true),
            Some(&admin_token),
        )
        .unwrap();

    let ResponseBody::Login(ro_login) = h
        .service
        .handle_with_token(
            &Request::Login {
                username: "auditor1".into(),
                password: "Auditor!Pass2026".into(),
            },
            &identity(false),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    let ro_token = ro_login.session_token;
    assert_eq!(ro_login.user.role, "read_only");
    assert!(ro_login.recovery_key_once.is_none());

    // Read-only operator succeeds on Dashboard, Audit Query, About, and ChangePassword...
    assert!(
        h.service
            .handle_with_token(&Request::GetDashboard, &identity(false), Some(&ro_token))
            .is_ok()
    );
    assert!(
        h.service
            .handle_with_token(&Request::GetAboutInfo, &identity(false), Some(&ro_token))
            .is_ok()
    );
    assert!(
        h.service
            .handle_with_token(
                &Request::ChangePassword {
                    current_password: "Auditor!Pass2026".into(),
                    new_password: "Auditor!NewPass99".into(),
                },
                &identity(false),
                Some(&ro_token),
            )
            .is_ok()
    );

    // ...but MUST BE REFUSED on policy mutation & user creation even if transport is admin!
    for forbidden in [
        Request::SetManufacturerDenied {
            id: "kingston".into(),
            denied: true,
            expected_policy_version: 1,
        },
        Request::CreateAppUser {
            username: "rogue".into(),
            display_name: "Rogue".into(),
            role: "admin".into(),
            password: "Rogue!Pass2026".into(),
        },
        Request::DeleteAppUser {
            username: "secadmin".into(),
        },
    ] {
        let e = h
            .service
            .handle_with_token(&forbidden, &identity(true), Some(&ro_token))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthorized);
    }

    // Read-only account MUST ALSO BE REFUSED on protected exit authorization!
    let exit_err = h
        .service
        .handle_with_token(
            &Request::VerifyExitAuthorization {
                username: "auditor1".into(),
                password: "Auditor!NewPass99".into(),
            },
            &identity(true),
            None,
        )
        .unwrap_err();
    assert_eq!(exit_err.code, ErrorCode::Unauthorized);

    // Admin wrong password fails; valid admin password succeeds with single-use exit nonce.
    let bad_exit = h
        .service
        .handle_with_token(
            &Request::VerifyExitAuthorization {
                username: "secadmin".into(),
                password: "WrongPassword!99".into(),
            },
            &identity(true),
            None,
        )
        .unwrap_err();
    assert_eq!(bad_exit.code, ErrorCode::Unauthorized);

    let ResponseBody::ExitAuthorized(exit_ok) = h
        .service
        .handle_with_token(
            &Request::VerifyExitAuthorization {
                username: "secadmin".into(),
                password: "Strong!Admin#2026".into(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(exit_ok.authorized);
    assert!(!exit_ok.exit_nonce.is_empty());

    // 4. Idle timeout locks/expires session cleanly.
    h.clock.advance(20 * 60 * 1000);
    let idle_err = h
        .service
        .handle_with_token(&Request::GetDashboard, &identity(true), Some(&admin_token))
        .unwrap_err();
    assert_eq!(idle_err.code, ErrorCode::Unauthorized);

    // 5. Lockout after repeated failed login attempts.
    for _ in 0..5 {
        let _ = h.service.handle_with_token(
            &Request::Login {
                username: "auditor1".into(),
                password: "WrongPassword!99".into(),
            },
            &identity(false),
            None,
        );
    }
    let locked_err = h
        .service
        .handle_with_token(
            &Request::Login {
                username: "auditor1".into(),
                password: "Auditor!NewPass99".into(),
            },
            &identity(false),
            None,
        )
        .unwrap_err();
    assert_eq!(locked_err.code, ErrorCode::Unauthorized);

    // 6. One-time recovery key resets password and rotates key; old key no longer works.
    let ResponseBody::RecoveryReset(reset) = h
        .service
        .handle_with_token(
            &Request::ResetPasswordWithRecovery {
                username: "secadmin".into(),
                recovery_key: recovery_key_1.clone(),
                new_password: "Recovered!Admin#77".into(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    let recovery_key_2 = reset.new_recovery_key_once.expect("rotated key");
    assert_ne!(recovery_key_1, recovery_key_2);

    // Old recovery key must fail now.
    let reused_err = h
        .service
        .handle_with_token(
            &Request::ResetPasswordWithRecovery {
                username: "secadmin".into(),
                recovery_key: recovery_key_1,
                new_password: "Another!Admin#88".into(),
            },
            &identity(true),
            None,
        )
        .unwrap_err();
    assert_eq!(reused_err.code, ErrorCode::Unauthorized);

    // Logging in with new password works.
    let ResponseBody::Login(rel) = h
        .service
        .handle_with_token(
            &Request::Login {
                username: "secadmin".into(),
                password: "Recovered!Admin#77".into(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(rel.user.username, "secadmin");
}

#[test]
fn phase5_persistence_third_party_preservation_and_startup_reconcile() {
    let h = harness("phase5", true);
    let (token, _) = setup_admin_session(&h.service);

    // Pre-existing third-party Windows GPO entry (non-USBSTOR/non-RustWard) must be preserved.
    let third_party = "PCI\\VEN_8086&DEV_9999".to_owned();
    MockGpo::write_entries(&h.pol.0, std::slice::from_ref(&third_party), &[], true);

    // Add a manufacturer deny and apply to Windows GPO.
    let ResponseBody::Manufacturers(m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    h.service
        .handle_with_token(
            &Request::SetManufacturerDenied {
                id: "sandisk".into(),
                denied: true,
                expected_policy_version: m.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();
    let ResponseBody::CompoundPolicyPlan(plan) = h
        .service
        .handle_with_token(
            &Request::ApplyCompoundPolicy {
                retroactive: true,
                expected_policy_version: m.policy_version + 1,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(plan.is_applied);
    assert!(
        plan.observed.active_denies.contains(&third_party),
        "third-party GPO entry must survive compound apply: {:?}",
        plan.observed.active_denies
    );
    assert!(
        plan.observed
            .active_denies
            .iter()
            .any(|id| id.to_ascii_uppercase().contains("KINGSTON")),
        "Kingston rule must be in GPO: {:?}",
        plan.observed.active_denies
    );

    // Simulate OS reboot where Windows GPO was externally cleared/drifted back to just third-party.
    MockGpo::write_entries(&h.pol.0, std::slice::from_ref(&third_party), &[], true);

    // Reopen fresh AppService over the same persisted database and run startup reconcile.
    let reopened = AppService::new(
        Store::open(&h.db_path, h.clock.clone()).unwrap(),
        h.clock.clone(),
        Box::new(h.inv.clone()),
        AppConfig {
            backend: BackendKind::WindowsService,
            allow_synthetic: false,
            backup_dir: None,
            database_location: "program_data".into(),
            app_version: "1.1.0-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_policy_source(Box::new(h.pol.clone()))
    .with_gpo_backend(h.gpo.clone())
    .with_windows_user_resolver(win_user_present)
    .with_app_auth(true);

    let outcome = reopened.reconcile_startup().unwrap();
    assert_eq!(outcome, "reconciled");

    let cap = h.pol.capture(h.clock.now_ms()).unwrap();
    let denies: Vec<String> = cap
        .values
        .values
        .iter()
        .filter(|(k, _)| k.key.to_ascii_uppercase().contains("DENYDEVICEIDS"))
        .filter_map(|(_, d)| match d {
            RegData::Sz(s) => Some(s.clone()),
            _ => None,
        })
        .collect();
    assert!(denies.contains(&third_party));
    assert!(
        denies
            .iter()
            .any(|s| s.to_ascii_uppercase().contains("KINGSTON"))
    );

    // Subsequent reconcile with zero drift reports already_in_sync without extra GPO write.
    let calls_before = *h.gpo.apply_calls.lock().unwrap();
    assert_eq!(reopened.reconcile_startup().unwrap(), "already_in_sync");
    assert_eq!(*h.gpo.apply_calls.lock().unwrap(), calls_before);

    // Disabling reconcile_on_startup skips reconciliation even after GPO drift.
    let (tok2, _) = match reopened
        .handle_with_token(
            &Request::Login {
                username: "secadmin".into(),
                password: "Strong!Admin#2026".into(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    {
        ResponseBody::Login(l) => (l.session_token, l.user),
        _ => panic!(),
    };
    reopened
        .handle_with_token(
            &Request::UpdateSettings {
                settings: SettingsView {
                    automatic_application_enabled: true,
                    reconcile_on_startup: false,
                    ..SettingsView::default()
                },
            },
            &identity(true),
            Some(&tok2),
        )
        .unwrap();
    MockGpo::write_entries(&h.pol.0, &[third_party], &[], true);
    assert_eq!(reopened.reconcile_startup().unwrap(), "skipped_disabled");
}

#[test]
fn phase6_bulk_manufacturer_preview_apply_preserves_custom_ids_and_overrides() {
    let h = harness("phase6", true);
    let (token, _) = setup_admin_session(&h.service);

    let ResponseBody::Manufacturers(m0) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    // Add custom brand + identifier first.
    let ResponseBody::Mutation(m1) = h
        .service
        .handle_with_token(
            &Request::AddManufacturer {
                input: ManufacturerInput {
                    id: Some("customcorp".into()),
                    display_name: "CustomCorp".into(),
                    aliases: vec![],
                    identifiers: vec![BrandIdentifier {
                        kind: IdentifierKind::UsbVid,
                        value: "DEAD".into(),
                        verification: Verification::VendorDocumented,
                        source: "custom_admin".into(),
                    }],
                    notes: None,
                },
                allowed: true,
                expected_policy_version: m0.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };

    // Preview ExplicitDenyAll before executing.
    let ResponseBody::BulkPreview(preview) = h
        .service
        .handle_with_token(
            &Request::PreviewBulkManufacturers {
                action: BulkManufacturerAction::ExplicitDenyAll,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(preview.total_manufacturers > 5);
    assert!(preview.manufacturers_changing > 0);
    assert!(preview.compiled_deny_ids_count > 0);

    // Apply bulk ExplicitDenyAll + Windows commit atomically.
    let ResponseBody::BulkApplyResult(applied) = h
        .service
        .handle_with_token(
            &Request::ApplyBulkManufacturers {
                action: BulkManufacturerAction::ExplicitDenyAll,
                apply_to_windows: true,
                retroactive: true,
                expected_policy_version: m1.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(applied.applied_to_windows);
    assert!(applied.policy_version > m1.policy_version);

    // Custom identifier is untouched and CustomCorp now transitioned to denied.
    let ResponseBody::Manufacturers(after_m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    let custom = after_m
        .manufacturers
        .iter()
        .find(|x| x.id == "customcorp")
        .unwrap();
    assert!(custom.denied);
    assert!(custom.identifiers.iter().any(|i| i.value.contains("DEAD")));

    // Apply AllowAll then UnconfiguredAll (local draft).
    let ResponseBody::BulkApplyResult(allow_res) = h
        .service
        .handle_with_token(
            &Request::ApplyBulkManufacturers {
                action: BulkManufacturerAction::AllowAll,
                apply_to_windows: false,
                retroactive: true,
                expected_policy_version: applied.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    let ResponseBody::BulkApplyResult(unc_res) = h
        .service
        .handle_with_token(
            &Request::ApplyBulkManufacturers {
                action: BulkManufacturerAction::UnconfiguredAll,
                apply_to_windows: false,
                retroactive: true,
                expected_policy_version: allow_res.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(unc_res.manufacturers_updated > 0);
    assert!(!unc_res.applied_to_windows);
}

#[test]
fn phase9_10_12_13_notifications_audit_wts_about_and_honest_dashboard() {
    let h = harness("phase9-13", true);
    let (token, _) = setup_admin_session(&h.service);

    // Refresh while GPO is empty (no rules in Windows) -> Kingston is not denied in Windows yet.
    let ResponseBody::Manufacturers(m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    h.service
        .handle_with_token(
            &Request::SetManufacturerDenied {
                id: "sandisk".into(),
                denied: true,
                expected_policy_version: m.policy_version,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();

    // With pending deny rule but no Windows GPO yet -> Dashboard reports pending_apply.
    let ResponseBody::Dashboard(dash_pending) = h
        .service
        .handle_with_token(&Request::GetDashboard, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(dash_pending.protection_category, "pending_apply");

    // Device refresh arrives without GPO enforcement -> usb_deny_not_enforced warning notification!
    h.service
        .handle_with_token(&Request::RefreshInventory, &identity(true), Some(&token))
        .unwrap();
    let ResponseBody::NotificationFeed(feed1) = h
        .service
        .handle_with_token(
            &Request::GetNotificationFeed {
                after_event_id: None,
            },
            &identity(false),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        feed1.items.iter().any(
            |n| n.category == "deny_not_enforced_warning" && !n.title_tr.contains("Engellendi")
        ),
        "unblocked denied device must emit honest warning, never 'Engellendi': {:?}",
        feed1.items
    );

    // Apply GPO & set Kingston present=true, problem_code=Some(28).
    h.service
        .handle_with_token(
            &Request::ApplyCompoundPolicy {
                retroactive: true,
                expected_policy_version: m.policy_version + 1,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();
    {
        let mut s = h.inv.0.lock().unwrap();
        let d = s
            .devices
            .iter_mut()
            .find(|d| d.instance_id.starts_with("USBSTOR\\DISK&VEN_KINGSTON"))
            .unwrap();
        d.present = Some(true);
        d.problem_code = Some(28);
    }
    h.service
        .handle_with_token(&Request::RefreshInventory, &identity(true), Some(&token))
        .unwrap();
    h.service
        .handle_with_token(
            &Request::GetEnforcementObservation,
            &identity(true),
            Some(&token),
        )
        .unwrap();

    // Feed after feed1.latest_event_id now emits verified "RustWard — USB Engellendi"!
    let ResponseBody::NotificationFeed(feed2) = h
        .service
        .handle_with_token(
            &Request::GetNotificationFeed {
                after_event_id: Some(feed1.latest_event_id),
            },
            &identity(false),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        feed2
            .items
            .iter()
            .any(|n| n.category == "blocked_verified" && n.title_tr.contains("USB Engellendi")),
        "expected verified USB Engellendi toast item: {:?}",
        feed2.items
    );
    // Polling with new cursor returns zero duplicates.
    let ResponseBody::NotificationFeed(feed3) = h
        .service
        .handle_with_token(
            &Request::GetNotificationFeed {
                after_event_id: Some(feed2.latest_event_id),
            },
            &identity(false),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(feed3.items.is_empty());

    // Dashboard now suppresses false "USB KORUMASI ETKİN DEĞİLDİR" / not-validated banner!
    let ResponseBody::Dashboard(dash_active) = h
        .service
        .handle_with_token(&Request::GetDashboard, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(dash_active.not_validated_banner, None);
    assert!(dash_active.protection_verified);
    assert!(
        matches!(
            dash_active.protection_category.as_str(),
            "protection_active" | "protection_partial" | "policy_applied_no_target"
        ),
        "unexpected category: {}",
        dash_active.protection_category
    );

    // Verify Audit chain, structured query, CSV export, and WTS attribution.
    let ResponseBody::AuditPage(page) = h
        .service
        .handle_with_token(
            &Request::QueryAuditEvents {
                query: EventQuery {
                    actor_username: Some("secadmin".into()),
                    limit: Some(10),
                    offset: Some(0),
                    ..EventQuery::default()
                },
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(page.chain_ok);
    assert!(page.total_count > 0);
    assert!(!page.events.is_empty());

    let ResponseBody::AuditChainVerification(chain) = h
        .service
        .handle_with_token(&Request::VerifyAuditChain, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    assert!(chain.intact);

    let ResponseBody::Export(csv) = h
        .service
        .handle_with_token(
            &Request::ExportEvents {
                query: EventQuery::default(),
                format: ExportFormat::Csv,
            },
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(csv.content.starts_with("id,utc,severity,kind,simulated"));
    assert!(csv.content.contains("actor_username"));

    // Ambiguous Windows session attribution test: resolver returning None leaves windows_user unset.
    let h_amb = AppService::new(
        Store::open_in_memory(h.clock.clone()).unwrap(),
        h.clock.clone(),
        Box::new(h.inv.clone()),
        AppConfig {
            backend: BackendKind::DevBackend,
            allow_synthetic: false,
            backup_dir: None,
            database_location: "memory".into(),
            app_version: "1.1.0-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_windows_user_resolver(win_user_ambiguous);
    h_amb.refresh_inventory().unwrap();
    let ResponseBody::AuditPage(amb_page) = h_amb
        .handle_with_token(
            &Request::QueryAuditEvents {
                query: EventQuery::default(),
            },
            &identity(true),
            None,
        )
        .unwrap()
    else {
        panic!();
    };
    assert!(
        amb_page.events.iter().all(|e| e.windows_user.is_none()),
        "ambiguous Windows user must never guess SYSTEM/wrong user"
    );

    // Phase 12 About metadata must include Yunus İNAN and NO org-confidential project codenames.
    let ResponseBody::AboutInfo(about) = h
        .service
        .handle_with_token(&Request::GetAboutInfo, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    assert_eq!(about.author, "Yunus İNAN");
    assert_eq!(
        about.tagline_tr,
        "Çevrimdışı USB Depolama Erişim Kontrolü ve Güvenlik Yönetimi"
    );
    let dumped = format!("{about:?}").to_ascii_lowercase();
    assert!(!dumped.contains("argon 4") && !dumped.contains("argon4"));
    assert!(!dumped.contains("phase"));
}

// ---------------------------------------------------------------------------
// 1.1.1: automatic application is a real, audited, default-off gate.
// ---------------------------------------------------------------------------

fn events_of(h: &Harness, token: &str, kind: &str) -> usize {
    match h
        .service
        .handle_with_token(
            &Request::ListEvents {
                query: EventQuery {
                    kind: Some(kind.into()),
                    ..EventQuery::default()
                },
            },
            &identity(true),
            Some(token),
        )
        .unwrap()
    {
        ResponseBody::Events(e) => e.len(),
        other => panic!("{other:?}"),
    }
}

fn deny_brand(h: &Harness, token: &str, id: &str) -> u64 {
    let ResponseBody::Manufacturers(m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(token))
        .unwrap()
    else {
        panic!();
    };
    h.service
        .handle_with_token(
            &Request::SetManufacturerDenied {
                id: id.into(),
                denied: true,
                expected_policy_version: m.policy_version,
            },
            &identity(true),
            Some(token),
        )
        .unwrap();
    m.policy_version + 1
}

fn apply(h: &Harness, token: &str, version: u64) -> Result<ResponseBody, rustward_ipc::IpcError> {
    h.service.handle_with_token(
        &Request::ApplyCompoundPolicy {
            retroactive: true,
            expected_policy_version: version,
        },
        &identity(true),
        Some(token),
    )
}

#[test]
fn v111_nothing_is_written_while_automatic_application_is_off() {
    let h = harness_with("v111-off", true, false);
    let (token, _) = setup_admin_session(&h.service);
    let version = deny_brand(&h, &token, "sandisk");

    // Apply, rollback and device recovery are all refused, and say why.
    // The refusal is typed, says why in both languages, and is not the
    // "service unavailable" code the desktop shows for an unreachable service.
    let e = apply(&h, &token, version).unwrap_err();
    assert_eq!(e.code, ErrorCode::FeatureDisabled, "{e:?}");
    assert!(
        e.message.contains("Automatic application is off"),
        "{}",
        e.message
    );
    assert!(
        e.message_tr
            .as_deref()
            .is_some_and(|m| m.contains("Otomatik uygulama kapalı")),
        "{e:?}"
    );
    let e = h
        .service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::FeatureDisabled, "{e:?}");

    // Each refusal is in the audit trail.
    assert_eq!(events_of(&h, &token, "windows_change_refused"), 2);

    // The plan does not offer what the service would refuse.
    let ResponseBody::CompoundPolicyPlan(plan) = h
        .service
        .handle_with_token(
            &Request::GetCompoundPolicyPlan,
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!()
    };
    assert!(!plan.can_apply);
    assert!(
        plan.blocker_reason
            .as_ref()
            .is_some_and(|b| b.en.contains("Automatic application is off")),
        "{:?}",
        plan.blocker_reason
    );

    // The backend was never reached and Windows policy is untouched.
    assert_eq!(*h.gpo.apply_calls.lock().unwrap(), 0);
    assert_eq!(*h.gpo.rollback_calls.lock().unwrap(), 0);
    assert!(h.gpo.restarted_instances.lock().unwrap().is_empty());
    assert!(h.pol.0.lock().unwrap().values.is_empty());
    // No audit record claims a write started.
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_mutation_started"),
        0
    );
}

#[test]
fn v111_enabling_is_an_audited_administrator_action_and_then_apply_works() {
    let h = harness_with("v111-on", true, false);
    let (token, _) = setup_admin_session(&h.service);
    let version = deny_brand(&h, &token, "sandisk");

    // A standard user cannot flip the switch.
    let e = h
        .service
        .handle_with_token(
            &Request::UpdateSettings {
                settings: SettingsView {
                    automatic_application_enabled: true,
                    ..SettingsView::default()
                },
            },
            &identity(false),
            None,
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unauthorized, "{e:?}");
    assert!(apply(&h, &token, version).is_err());

    h.service
        .handle_with_token(
            &Request::UpdateSettings {
                settings: SettingsView {
                    automatic_application_enabled: true,
                    ..SettingsView::default()
                },
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();
    assert_eq!(events_of(&h, &token, "automatic_application_enabled"), 1);

    apply(&h, &token, version).unwrap();
    assert_eq!(*h.gpo.apply_calls.lock().unwrap(), 1);

    // Turning it off again is audited and blocks further writes.
    h.service
        .handle_with_token(
            &Request::UpdateSettings {
                settings: SettingsView::default(),
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();
    assert_eq!(events_of(&h, &token, "automatic_application_disabled"), 1);
    assert_translated(
        &h,
        &token,
        &[
            "automatic_application_enabled",
            "automatic_application_disabled",
        ],
    );
    assert!(
        h.service
            .handle_with_token(
                &Request::RollbackCompoundPolicy,
                &identity(true),
                Some(&token)
            )
            .is_err()
    );
    assert_eq!(*h.gpo.rollback_calls.lock().unwrap(), 0);
}

fn reopen(h: &Harness) -> AppService {
    AppService::new(
        Store::open(&h.db_path, h.clock.clone()).unwrap(),
        h.clock.clone(),
        Box::new(h.inv.clone()),
        AppConfig {
            backend: BackendKind::WindowsService,
            allow_synthetic: false,
            backup_dir: None,
            database_location: "test".into(),
            app_version: "1.1.1-test".into(),
        },
        &default_policy_state().unwrap(),
    )
    .unwrap()
    .with_policy_source(Box::new(h.pol.clone()))
    .with_gpo_backend(h.gpo.clone())
    .with_windows_user_resolver(win_user_present)
    .with_app_auth(true)
}

#[test]
fn v111_startup_only_reports_drift_while_automatic_application_is_off() {
    let h = harness("v111-drift", true);
    let (token, _) = setup_admin_session(&h.service);
    let version = deny_brand(&h, &token, "sandisk");
    apply(&h, &token, version).unwrap();
    let applied = *h.gpo.apply_calls.lock().unwrap();

    // The administrator turns automatic application off (startup option on).
    h.service
        .handle_with_token(
            &Request::UpdateSettings {
                settings: SettingsView {
                    automatic_application_enabled: false,
                    reconcile_on_startup: true,
                    ..SettingsView::default()
                },
            },
            &identity(true),
            Some(&token),
        )
        .unwrap();
    // Windows policy is cleared behind RustWard's back, then the service restarts.
    *h.pol.0.lock().unwrap() = PolicySnapshot::default();
    let reopened = reopen(&h);
    assert_eq!(reopened.reconcile_startup().unwrap(), "drift_detected");
    assert_eq!(
        *h.gpo.apply_calls.lock().unwrap(),
        applied,
        "no unattended write"
    );
    assert!(h.pol.0.lock().unwrap().values.is_empty());
}

#[test]
fn v111_startup_refuses_to_reapply_a_rule_that_now_matches_an_internal_disk() {
    let h = harness("v111-internal", true);
    let (token, _) = setup_admin_session(&h.service);
    let version = deny_brand(&h, &token, "sandisk");
    let ResponseBody::CompoundPolicyPlan(plan) = apply(&h, &token, version).unwrap() else {
        panic!();
    };
    let applied = *h.gpo.apply_calls.lock().unwrap();
    let brand_id = plan
        .compiled
        .deny_hardware_ids
        .iter()
        .find(|i| i.to_ascii_uppercase().starts_with("SCSI\\"))
        .cloned()
        .unwrap_or_else(|| plan.compiled.deny_hardware_ids[0].clone());

    // After the approval an internal SATA disk of the denied brand is fitted.
    {
        let mut snap = h.inv.0.lock().unwrap();
        let mut j = serde_json::to_value(&*snap).unwrap();
        j["devices"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "instance_id": "SCSI\\DISK&VEN_SANDISK&PROD_SDSSDA240G\\INSTANCE-REDACTED-INTERNAL",
                "parent_instance_id": "PCI\\VEN_8086&DEV_A102\\INSTANCE-REDACTED-AHCI",
                "class_name": "DiskDrive",
                "friendly_name": "SanDisk SDSSDA240G",
                "hardware_ids": [brand_id],
                "present": true
            }));
        *snap = DeviceSnapshot::from_json(&j.to_string()).unwrap();
    }
    *h.pol.0.lock().unwrap() = PolicySnapshot::default();
    let reopened = reopen(&h);
    assert_eq!(reopened.reconcile_startup().unwrap(), "refused_safety");
    assert_eq!(
        *h.gpo.apply_calls.lock().unwrap(),
        applied,
        "nothing re-applied"
    );
}

#[test]
fn v111_entries_an_administrator_created_by_hand_are_never_removed() {
    let h = harness("v111-owner", true);
    let (token, _) = setup_admin_session(&h.service);
    // Created in gpedit.msc by an administrator; RustWard never wrote them.
    let manual = vec![
        "USBSTOR\\DiskAcme____Recorder________1.00".to_owned(),
        "SCSI\\DiskAcme____Archive_________".to_owned(),
        "USB\\VID_0781&PID_5581".to_owned(),
    ];
    MockGpo::write_entries(&h.pol.0, &manual, &[], true);

    let version = deny_brand(&h, &token, "sandisk");
    let ResponseBody::CompoundPolicyPlan(applied) = apply(&h, &token, version).unwrap() else {
        panic!();
    };
    assert!(!applied.compiled.deny_hardware_ids.is_empty());
    // Rules somebody else created are not drift: the plan is in sync with
    // them present.
    assert!(applied.diff.is_synchronized, "{:?}", applied.diff);
    assert!(applied.is_applied);
    h.service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap();

    let ResponseBody::CompoundPolicyPlan(after) = h
        .service
        .handle_with_token(
            &Request::GetCompoundPolicyPlan,
            &identity(true),
            Some(&token),
        )
        .unwrap()
    else {
        panic!();
    };
    for m in &manual {
        assert!(
            after
                .observed
                .active_denies
                .iter()
                .any(|d| d.eq_ignore_ascii_case(m)),
            "{m} was removed: {:?}",
            after.observed.active_denies
        );
    }
    for own in &applied.compiled.deny_hardware_ids {
        assert!(
            !after
                .observed
                .active_denies
                .iter()
                .any(|d| d.eq_ignore_ascii_case(own)),
            "RustWard's own entry {own} must be removed by rollback"
        );
    }
}

// ---------------------------------------------------------------------------
// V1.1.1 — explicit enforcement lifecycle
// ---------------------------------------------------------------------------

fn lifecycle(h: &Harness, token: &str) -> rustward_ipc::messages::LifecycleView {
    match h
        .service
        .handle_with_token(&Request::GetDashboard, &identity(true), Some(token))
        .unwrap()
    {
        ResponseBody::Dashboard(d) => {
            // The dashboard may never claim more than the lifecycle does.
            assert_eq!(d.protection_verified, d.lifecycle.verified_enforcement);
            if d.protection_category == "protection_active" {
                assert_eq!(d.lifecycle.state, "verified_enforced");
            }
            d.lifecycle
        }
        other => panic!("{other:?}"),
    }
}

fn refresh(h: &Harness, token: &str) {
    h.service
        .handle_with_token(&Request::RefreshInventory, &identity(true), Some(token))
        .unwrap();
}

/// `(from, to, workflow_transition)` of every recorded change, oldest first.
fn transitions(h: &Harness, token: &str) -> Vec<(String, String, bool)> {
    let ResponseBody::Events(mut events) = h
        .service
        .handle_with_token(
            &Request::ListEvents {
                query: EventQuery {
                    kind: Some("enforcement_state_changed".into()),
                    ..EventQuery::default()
                },
            },
            &identity(true),
            Some(token),
        )
        .unwrap()
    else {
        panic!();
    };
    events.sort_by_key(|e| e.id);
    events
        .iter()
        .map(|e| {
            (
                e.details["from"].as_str().unwrap().to_string(),
                e.details["to"].as_str().unwrap().to_string(),
                e.details["workflow_transition"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn set_kingston_problem(h: &Harness, code: Option<u32>) {
    let mut s = h.inv.0.lock().unwrap();
    for d in &mut s.devices {
        if d.instance_id.to_ascii_uppercase().contains("KINGSTON")
            || d.instance_id.to_ascii_uppercase().contains("VID_0951")
        {
            d.problem_code = code;
        }
    }
}

#[test]
fn v111_lifecycle_never_reports_enforcement_without_a_current_windows_denial() {
    let h = harness("v111-lifecycle", true);
    let (token, _) = setup_admin_session(&h.service);

    // Nothing is in Windows. The default rules deny Kingston, so there is a
    // draft, but no protection of any kind.
    refresh(&h, &token);
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "policy_draft", "{l:?}");
    assert!(!l.verified_enforcement);
    assert_eq!(l.evidence, "windows");

    // Applied and read back. The Kingston stick was installed before the
    // policy and still works: that contradicts the policy, so the state is a
    // failed verification — not "protection active".
    let ResponseBody::Manufacturers(m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(&token))
        .unwrap()
    else {
        panic!();
    };
    apply(&h, &token, m.policy_version).unwrap();
    refresh(&h, &token);
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "verification_failed", "{l:?}");
    assert!(!l.verified_enforcement);

    // Windows now refuses the stick (Code 28) while the policy still reads
    // back as expected: only now is enforcement verified.
    set_kingston_problem(&h, Some(28));
    refresh(&h, &token);
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "verified_enforced", "{l:?}");
    assert!(l.verified_enforcement);
    assert!(l.denied_now >= 1);
    assert!(l.since_ms.is_some());

    // The stick is unplugged: the earlier denial is history, not a current
    // denial.
    {
        let mut s = h.inv.0.lock().unwrap();
        s.devices.retain(|d| {
            !d.instance_id.to_ascii_uppercase().contains("KINGSTON")
                && !d.instance_id.to_ascii_uppercase().contains("VID_0951")
        });
    }
    refresh(&h, &token);
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "verification_pending", "{l:?}");
    assert!(!l.verified_enforcement);

    // Rolled back and read back.
    h.service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap();
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "rolled_back", "{l:?}");
    assert!(!l.verified_enforcement);

    // Every change was recorded, in order, as one unbroken chain.
    let t = transitions(&h, &token);
    let states: Vec<&str> = t.iter().map(|(_, to, _)| to.as_str()).collect();
    assert_eq!(
        states,
        [
            "policy_draft",
            "verification_failed",
            "verified_enforced",
            "verification_pending",
            "rolled_back"
        ],
        "{t:?}"
    );
    assert_eq!(t[0].0, "none");
    for w in t.windows(2) {
        assert_eq!(w[0].1, w[1].0, "chain broken: {t:?}");
    }
    assert!(t.iter().all(|(_, _, workflow)| *workflow), "{t:?}");
}

#[test]
fn v111_reading_the_dashboard_never_writes_a_lifecycle_record() {
    let h = harness("v111-lifecycle-read", true);
    let (token, _) = setup_admin_session(&h.service);
    for _ in 0..3 {
        let l = lifecycle(&h, &token);
        // Derived and shown, but not recorded by a read.
        assert_eq!(l.state, "policy_draft");
        assert_eq!(l.since_ms, None);
    }
    assert!(transitions(&h, &token).is_empty());
}

#[test]
fn v111_a_policy_changed_by_hand_is_recorded_as_outside_the_workflow() {
    let h = harness("v111-lifecycle-oob", true);
    let (token, _) = setup_admin_session(&h.service);
    refresh(&h, &token);

    // Somebody writes a deny rule straight into Windows (Group Policy
    // Editor), bypassing RustWard, and Windows refuses the Kingston stick.
    MockGpo::write_entries(
        &h.pol.0,
        &["USB\\VID_0951&PID_1666".to_string()],
        &[],
        false,
    );
    set_kingston_problem(&h, Some(28));
    refresh(&h, &token);

    // Windows really does refuse a device, but the policy in Windows is not
    // the policy RustWard expects: applied, not verified.
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "applied", "{l:?}");
    assert!(!l.verified_enforcement);
    assert!(!l.workflow_transition);

    let t = transitions(&h, &token);
    assert_eq!(
        t.last().unwrap(),
        &("policy_draft".to_string(), "applied".to_string(), false),
        "{t:?}"
    );
}

// ---------------------------------------------------------------------------
// V1.1.1 — nothing is reported as done unless Windows shows it
// ---------------------------------------------------------------------------

/// Every audit record of the given kinds has a Turkish rendering.
fn assert_translated(h: &Harness, token: &str, kinds: &[&str]) {
    for kind in kinds {
        let ResponseBody::Events(events) = h
            .service
            .handle_with_token(
                &Request::ListEvents {
                    query: EventQuery {
                        kind: Some((*kind).into()),
                        ..EventQuery::default()
                    },
                },
                &identity(true),
                Some(token),
            )
            .unwrap()
        else {
            panic!();
        };
        assert!(!events.is_empty(), "no {kind} event");
        for e in events {
            assert!(
                !e.message_tr.is_empty() && !e.message_tr.starts_with("[çevrilmedi]"),
                "{kind}: {}",
                e.message_tr
            );
        }
    }
}

fn default_version(h: &Harness, token: &str) -> u64 {
    let ResponseBody::Manufacturers(m) = h
        .service
        .handle_with_token(&Request::ListManufacturers, &identity(true), Some(token))
        .unwrap()
    else {
        panic!();
    };
    m.policy_version
}

#[test]
fn v111_a_write_that_does_not_show_up_in_windows_is_not_recorded_as_applied() {
    let h = harness("v111-apply-unverified", true);
    let (token, _) = setup_admin_session(&h.service);
    refresh(&h, &token);
    *h.gpo.drop_writes.lock().unwrap() = true;

    let e = apply(&h, &token, default_version(&h, &token)).unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal, "{e:?}");
    assert!(
        e.message.contains("not reported as applied"),
        "{}",
        e.message
    );
    assert_eq!(*h.gpo.apply_calls.lock().unwrap(), 1);
    assert_eq!(events_of(&h, &token, "compound_enforcement_applied"), 0);
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_apply_unverified"),
        1
    );
    // The lifecycle does not move into Windows either.
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "policy_draft", "{l:?}");
    assert!(!l.verified_enforcement);
    assert_translated(&h, &token, &["compound_enforcement_apply_unverified"]);
}

#[test]
fn v111_a_failed_rollback_is_audited_and_stays_pending() {
    let h = harness("v111-rollback-failed", true);
    let (token, _) = setup_admin_session(&h.service);
    refresh(&h, &token);
    apply(&h, &token, default_version(&h, &token)).unwrap();

    *h.gpo.fail_restore.lock().unwrap() = true;
    let e = h
        .service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal, "{e:?}");
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_rollback_failed"),
        1
    );
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_rollback_verified"),
        0
    );
    // The policy is still in Windows; the state says the rollback is not done.
    refresh(&h, &token);
    let l = lifecycle(&h, &token);
    assert_eq!(l.state, "rollback_pending", "{l:?}");

    // A rollback that reports success but leaves the rules in place is a
    // mismatch, not a verified rollback.
    *h.gpo.fail_restore.lock().unwrap() = false;
    *h.gpo.drop_writes.lock().unwrap() = true;
    let e = h
        .service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap_err();
    assert!(
        e.message.contains("not reported as rolled back"),
        "{}",
        e.message
    );
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_rollback_mismatch"),
        1
    );
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_rollback_verified"),
        0
    );

    // Once the rollback really happens it is verified and recorded.
    *h.gpo.drop_writes.lock().unwrap() = false;
    h.service
        .handle_with_token(
            &Request::RollbackCompoundPolicy,
            &identity(true),
            Some(&token),
        )
        .unwrap();
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_rollback_verified"),
        1
    );
    assert_eq!(lifecycle(&h, &token).state, "rolled_back");
    assert_translated(
        &h,
        &token,
        &[
            "compound_enforcement_rollback_failed",
            "compound_enforcement_rollback_mismatch",
            "compound_enforcement_rollback_verified",
            "enforcement_state_changed",
        ],
    );
}

#[test]
fn v111_without_administrator_privileges_nothing_is_applied_and_the_refusal_is_audited() {
    let h = harness("v111-no-admin", true);
    let (token, _) = setup_admin_session(&h.service);
    let version = default_version(&h, &token);

    for request in [
        Request::ApplyCompoundPolicy {
            retroactive: true,
            expected_policy_version: version,
        },
        Request::RollbackCompoundPolicy,
        Request::UpdateSettings {
            settings: SettingsView {
                automatic_application_enabled: true,
                ..SettingsView::default()
            },
        },
    ] {
        // A standard Windows user, even with a valid RustWard administrator
        // session token, through the real request pipeline.
        let e = rustward_ipc::rpc::process(
            &rustward_ipc::RequestEnvelope {
                version: rustward_ipc::PROTOCOL_VERSION,
                request_id: 1,
                request: request.clone(),
                auth_token: Some(token.clone()),
            },
            &identity(false),
            &h.service,
        )
        .result
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthorized, "{request:?}: {e:?}");
    }
    assert_eq!(*h.gpo.apply_calls.lock().unwrap(), 0);
    assert_eq!(*h.gpo.rollback_calls.lock().unwrap(), 0);
    assert!(h.pol.0.lock().unwrap().values.is_empty());
    assert_eq!(
        events_of(&h, &token, "compound_enforcement_mutation_started"),
        0
    );
    assert_eq!(events_of(&h, &token, "automatic_application_enabled"), 0);
    // Every refusal is in the audit trail.
    assert!(events_of(&h, &token, "authorization_failed") >= 3);
}
