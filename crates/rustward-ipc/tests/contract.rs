//! Golden contract test: the request names and access levels that the
//! TypeScript client relies on (`apps/rustward-desktop/src/api/types.ts`).
//!
//! Regenerate with `RUSTWARD_BLESS=1 cargo test -p rustward-ipc --test contract`
//! after an intentional protocol change; the frontend test then fails until the
//! TypeScript mirror is updated too.

use rustward_core::policy_edit::{BulkManufacturerAction, ManufacturerInput};
use rustward_ipc::PROTOCOL_VERSION;
use rustward_ipc::messages::{AccessLevel, EventQuery, ExportFormat, Request, SettingsView};
use serde_json::{Value, json};

fn input() -> ManufacturerInput {
    ManufacturerInput {
        id: None,
        display_name: "X".into(),
        aliases: vec![],
        identifiers: vec![],
        notes: None,
    }
}

fn settings() -> SettingsView {
    SettingsView {
        theme: "system".into(),
        language: "tr".into(),
        notifications_enabled: true,
        audit_retention_days: 365,
        inventory_refresh_seconds: 30,
        ..SettingsView::default()
    }
}

/// One sample of every request. The `match` below makes adding a variant
/// without updating this list a compile error.
fn all_requests() -> Vec<Request> {
    let all = vec![
        Request::GetDashboard,
        Request::ListDevices {
            include_absent: true,
        },
        Request::ListManufacturers,
        Request::ExplainDevice {
            device_key: "k".into(),
        },
        Request::ListBlocked { limit: 1 },
        Request::ListEvents {
            query: EventQuery::default(),
        },
        Request::ListPolicyChanges { limit: 1 },
        Request::GetDiagnostics,
        Request::GetEnforcementReadiness,
        Request::GetEnforcementObservation,
        Request::GetPolicyChecklist {
            device_key: "k".into(),
            retroactive: true,
        },
        Request::GetEnforcementSession,
        Request::GetSettings,
        Request::RunSimulation,
        Request::PrepareEnforcementSession {
            device_key: "k".into(),
            retroactive: false,
        },
        Request::PrepareDefaultDenySession,
        Request::VerifyEnforcementApplied {
            session_id: "s".into(),
        },
        Request::VerifyEnforcementRollback {
            session_id: "s".into(),
        },
        Request::CancelEnforcementSession {
            session_id: "s".into(),
        },
        Request::AddManufacturer {
            input: input(),
            allowed: true,
            expected_policy_version: 1,
        },
        Request::UpdateManufacturer {
            id: "x".into(),
            input: input(),
            expected_policy_version: 1,
        },
        Request::RemoveManufacturer {
            id: "x".into(),
            expected_policy_version: 1,
        },
        Request::SetManufacturerAllowed {
            id: "x".into(),
            allowed: true,
            expected_policy_version: 1,
        },
        Request::SetManufacturerDenied {
            id: "x".into(),
            denied: true,
            expected_policy_version: 1,
        },
        Request::SetRuleEnabled {
            id: "x".into(),
            enabled: true,
            expected_policy_version: 1,
        },
        Request::UpdateSettings {
            settings: settings(),
        },
        Request::ExportEvents {
            query: EventQuery::default(),
            format: ExportFormat::Csv,
        },
        Request::ApplyRetention,
        Request::CreateBackup,
        Request::RefreshInventory,
        Request::LoadSyntheticInventory,
        Request::SetWorkstationId {
            workstation_id: "PC-02".into(),
            expected_policy_version: 1,
        },
        Request::ListBackups,
        Request::PrepareRestore {
            file_name: "rustward-backup-1.db".into(),
        },
        Request::ApplyRestore {
            restore_id: "0123456789abcdef0123456789abcdef".into(),
            expected_policy_version: 1,
        },
        Request::ApplyDeviceBlock {
            session_id: Some("0123456789abcdef".into()),
            device_key: None,
            retroactive: true,
        },
        Request::RestoreDevicePolicy {
            session_id: Some("0123456789abcdef".into()),
            device_key: None,
        },
        Request::GetCompoundPolicyPlan,
        Request::ApplyCompoundPolicy {
            retroactive: true,
            expected_policy_version: 1,
        },
        Request::RollbackCompoundPolicy,
        Request::RecoverDevice {
            device_key: "0123456789abcdef0123456789abcdef".into(),
        },
        Request::GetAuthStatus,
        Request::SetupInitialAdmin {
            username: "secadmin".into(),
            display_name: "Security Admin".into(),
            password: "InitPassword#1".into(),
        },
        Request::Login {
            username: "secadmin".into(),
            password: "InitPassword#1".into(),
        },
        Request::Logout,
        Request::LockSession,
        Request::HeartbeatSession,
        Request::ChangePassword {
            current_password: "InitPassword#1".into(),
            new_password: "NewPassword#2".into(),
        },
        Request::ResetPasswordWithRecovery {
            username: "secadmin".into(),
            recovery_key: "RWREC-AAAAA-BBBBB-CCCCC-DDDDD-EEEEE".into(),
            new_password: "NewPassword#2".into(),
        },
        Request::CreateAppUser {
            username: "viewer1".into(),
            display_name: "Auditor".into(),
            role: "read_only".into(),
            password: "ViewerPass#1".into(),
        },
        Request::ListAppUsers,
        Request::DeleteAppUser {
            username: "viewer1".into(),
        },
        Request::VerifyExitAuthorization {
            username: "secadmin".into(),
            password: "InitPassword#1".into(),
        },
        Request::PreviewBulkManufacturers {
            action: BulkManufacturerAction::AllowAll,
            selected_brand_ids: vec![],
        },
        Request::ApplyBulkManufacturers {
            action: BulkManufacturerAction::ExplicitDenyAll,
            selected_brand_ids: vec![],
            apply_to_windows: true,
            retroactive: true,
            expected_policy_version: 1,
        },
        Request::SetEnforcementMode {
            mode: rustward_core::policy::PolicyEnforcementMode::DefaultDeny,
            apply_to_windows: true,
            retroactive: false,
            expected_policy_version: 1,
        },
        Request::ApplyAllowlistSelection {
            allowed_brand_ids: vec!["sandisk".into()],
            default_deny_mode: true,
            apply_to_windows: true,
            retroactive: false,
            expected_policy_version: 1,
        },
        Request::VerifyBrandHardwareId {
            brand_id: "aselsan".into(),
            hardware_id: r"USBSTOR\DiskASELSAN_Secure__1.00".into(),
            source: "Lab observation".into(),
        },
        Request::GetNotificationFeed {
            after_event_id: Some(0),
        },
        Request::QueryAuditEvents {
            query: EventQuery::default(),
        },
        Request::VerifyAuditChain,
        Request::GetAboutInfo,
    ];
    for r in &all {
        // Exhaustiveness guard.
        match r {
            Request::GetDashboard
            | Request::ListDevices { .. }
            | Request::ListManufacturers
            | Request::ExplainDevice { .. }
            | Request::ListBlocked { .. }
            | Request::ListEvents { .. }
            | Request::ListPolicyChanges { .. }
            | Request::GetDiagnostics
            | Request::GetEnforcementReadiness
            | Request::GetEnforcementObservation
            | Request::GetPolicyChecklist { .. }
            | Request::GetEnforcementSession
            | Request::GetSettings
            | Request::RunSimulation
            | Request::PrepareEnforcementSession { .. }
            | Request::PrepareDefaultDenySession
            | Request::VerifyEnforcementApplied { .. }
            | Request::VerifyEnforcementRollback { .. }
            | Request::CancelEnforcementSession { .. }
            | Request::AddManufacturer { .. }
            | Request::UpdateManufacturer { .. }
            | Request::RemoveManufacturer { .. }
            | Request::SetManufacturerAllowed { .. }
            | Request::SetManufacturerDenied { .. }
            | Request::SetRuleEnabled { .. }
            | Request::UpdateSettings { .. }
            | Request::ExportEvents { .. }
            | Request::ApplyRetention
            | Request::CreateBackup
            | Request::RefreshInventory
            | Request::LoadSyntheticInventory
            | Request::SetWorkstationId { .. }
            | Request::ListBackups
            | Request::PrepareRestore { .. }
            | Request::ApplyRestore { .. }
            | Request::ApplyDeviceBlock { .. }
            | Request::RestoreDevicePolicy { .. }
            | Request::GetCompoundPolicyPlan
            | Request::ApplyCompoundPolicy { .. }
            | Request::RollbackCompoundPolicy
            | Request::RecoverDevice { .. }
            | Request::GetAuthStatus
            | Request::SetupInitialAdmin { .. }
            | Request::Login { .. }
            | Request::Logout
            | Request::LockSession
            | Request::HeartbeatSession
            | Request::ChangePassword { .. }
            | Request::ResetPasswordWithRecovery { .. }
            | Request::CreateAppUser { .. }
            | Request::ListAppUsers
            | Request::DeleteAppUser { .. }
            | Request::VerifyExitAuthorization { .. }
            | Request::PreviewBulkManufacturers { .. }
            | Request::ApplyBulkManufacturers { .. }
            | Request::SetEnforcementMode { .. }
            | Request::ApplyAllowlistSelection { .. }
            | Request::VerifyBrandHardwareId { .. }
            | Request::GetNotificationFeed { .. }
            | Request::QueryAuditEvents { .. }
            | Request::VerifyAuditChain
            | Request::GetAboutInfo => {}
        }
    }
    all
}

fn contract() -> Value {
    let requests: Vec<Value> = all_requests()
        .iter()
        .map(|r| {
            let access = match r.access_level() {
                AccessLevel::ReadOnly => "read_only",
                AccessLevel::Administrator => "administrator",
            };
            json!({ "type": r.name(), "access": access })
        })
        .collect();
    json!({ "protocol_version": PROTOCOL_VERSION, "requests": requests })
}

#[test]
fn request_contract_matches_golden_file() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("contract/request-types.json");
    let mut rendered = serde_json::to_string_pretty(&contract()).unwrap();
    rendered.push('\n');
    if std::env::var_os("RUSTWARD_BLESS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    let golden = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        golden.replace("\r\n", "\n"),
        rendered,
        "IPC contract changed; re-bless and update the TypeScript mirror"
    );
}

#[test]
fn every_request_round_trips() {
    for r in all_requests() {
        let s = serde_json::to_string(&r).unwrap();
        let back: Request = serde_json::from_str(&s).unwrap();
        assert_eq!(back, r);
    }
}

#[test]
fn names_are_unique_snake_case() {
    let names: Vec<String> = all_requests().iter().map(Request::name).collect();
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len());
    assert!(
        names
            .iter()
            .all(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
    );
}
