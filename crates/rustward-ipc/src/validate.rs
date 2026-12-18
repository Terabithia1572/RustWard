//! Server-side request validation. Runs before authorization-dependent
//! handlers; the frontend's own validation is a convenience only.

use rustward_core::catalog::IdentifierKind;
use rustward_core::policy_edit::{MAX_ALIASES, MAX_IDENTIFIERS, MAX_TEXT_LEN, ManufacturerInput};

use crate::messages::{EventQuery, Request, SettingsView};
use crate::{ErrorCode, IpcError};

/// Maximum rows for list requests.
pub const MAX_LIST_LIMIT: u32 = 5000;

fn bad(msg: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::InvalidRequest, msg)
}

fn slug(field: &str, s: &str) -> Result<(), IpcError> {
    if (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        Ok(())
    } else {
        Err(bad(format!("{field} must match [a-z0-9-]{{1,32}}")))
    }
}

fn text(field: &str, s: &str, max: usize) -> Result<(), IpcError> {
    if s.chars().count() > max {
        return Err(bad(format!("{field} longer than {max} characters")));
    }
    if s.chars().any(char::is_control) {
        return Err(bad(format!("{field} contains control characters")));
    }
    Ok(())
}

fn manufacturer(input: &ManufacturerInput) -> Result<(), IpcError> {
    if let Some(id) = &input.id {
        slug("id", id)?;
    }
    text("display_name", &input.display_name, MAX_TEXT_LEN)?;
    if input.display_name.trim().is_empty() {
        return Err(bad("display_name is required"));
    }
    if input.aliases.len() > MAX_ALIASES {
        return Err(bad(format!("at most {MAX_ALIASES} aliases")));
    }
    for a in &input.aliases {
        text("alias", a, MAX_TEXT_LEN)?;
    }
    if input.identifiers.len() > MAX_IDENTIFIERS {
        return Err(bad(format!("at most {MAX_IDENTIFIERS} identifiers")));
    }
    for i in &input.identifiers {
        text("identifier source", &i.source, MAX_TEXT_LEN)?;
        match i.kind {
            IdentifierKind::InquiryVendor => text("inquiry vendor", &i.value, 8)?,
            IdentifierKind::UsbVid => {
                if !(i.value.len() == 4 && i.value.bytes().all(|b| b.is_ascii_hexdigit())) {
                    return Err(bad("usb_vid must be 4 hex digits"));
                }
            }
            IdentifierKind::HardwareId => {
                text("hardware_id", &i.value, 260)?;
                rustward_enforcement::compound_policy::validate_hardware_id(&i.value)
                    .map_err(bad)?;
            }
        }
    }
    if let Some(n) = &input.notes {
        text("notes", n, MAX_TEXT_LEN)?;
    }
    Ok(())
}

fn query(q: &EventQuery) -> Result<(), IpcError> {
    if let Some(t) = &q.text {
        text("text", t, 200)?;
    }
    if let Some(m) = &q.manufacturer_id {
        text("manufacturer_id", m, 64)?;
    }
    if let Some(d) = &q.device_query {
        text("device_query", d, 128)?;
    }
    if let Some(w) = &q.windows_user {
        text("windows_user", w, 128)?;
    }
    if let Some(e) = &q.effective_decision {
        text("effective_decision", e, 64)?;
    }
    if let Some(a) = &q.actor_username {
        text("actor_username", a, 64)?;
    }
    if let Some(s) = &q.min_severity
        && !["info", "warning", "critical"].contains(&s.as_str())
    {
        return Err(bad("min_severity must be info, warning or critical"));
    }
    if let Some(k) = &q.kind
        && !(1..=64).contains(&k.len())
    {
        return Err(bad("kind length out of range"));
    }
    if let Some(k) = &q.kind
        && !k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    {
        return Err(bad("kind must match [a-z_]+"));
    }
    if let (Some(a), Some(b)) = (q.since_ms, q.until_ms)
        && a > b
    {
        return Err(bad("since_ms must not be after until_ms"));
    }
    if q.limit.is_some_and(|l| l == 0 || l > MAX_LIST_LIMIT) {
        return Err(bad(format!("limit must be 1..={MAX_LIST_LIMIT}")));
    }
    Ok(())
}

fn settings(s: &SettingsView) -> Result<(), IpcError> {
    if !["system", "light", "dark"].contains(&s.theme.as_str()) {
        return Err(bad("theme must be system, light or dark"));
    }
    if !["tr", "en"].contains(&s.language.as_str()) {
        return Err(bad("language must be tr or en"));
    }
    if !(30..=3650).contains(&s.audit_retention_days) {
        return Err(bad("audit_retention_days must be 30..=3650"));
    }
    if !(5..=3600).contains(&s.inventory_refresh_seconds) {
        return Err(bad("inventory_refresh_seconds must be 5..=3600"));
    }
    if !(1..=240).contains(&s.session_idle_timeout_minutes) {
        return Err(bad("session_idle_timeout_minutes must be 1..=240"));
    }
    Ok(())
}

fn non_empty_text(field: &str, s: &str, max: usize) -> Result<(), IpcError> {
    text(field, s, max)?;
    if s.trim().is_empty() {
        return Err(bad(format!("{field} is required")));
    }
    Ok(())
}

fn validate_secret_input(field: &str, s: &str) -> Result<(), IpcError> {
    if s.is_empty() {
        return Err(bad(format!("{field} is required")));
    }
    if s.chars().count() > 128 {
        return Err(bad(format!("{field} longer than 128 characters")));
    }
    if s.chars().any(char::is_control) {
        return Err(bad(format!("{field} contains control characters")));
    }
    Ok(())
}

fn limit(l: u32, max: u32) -> Result<(), IpcError> {
    if l == 0 || l > max {
        Err(bad(format!("limit must be 1..={max}")))
    } else {
        Ok(())
    }
}

/// Validate a request's fields.
pub fn validate_request(r: &Request) -> Result<(), IpcError> {
    match r {
        Request::GetDashboard
        | Request::ListDevices { .. }
        | Request::ListManufacturers
        | Request::GetDiagnostics
        | Request::GetEnforcementReadiness
        | Request::GetEnforcementObservation
        | Request::GetEnforcementSession
        | Request::GetSettings
        | Request::RunSimulation
        | Request::ApplyRetention
        | Request::CreateBackup
        | Request::RefreshInventory
        | Request::LoadSyntheticInventory
        | Request::PrepareDefaultDenySession => Ok(()),
        Request::ApplyDeviceBlock {
            session_id,
            device_key,
            ..
        } => {
            if let Some(sid) = session_id
                && !(sid.len() == 16 && sid.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(bad("session_id must be 16 hex characters"));
            }
            if let Some(dk) = device_key
                && !(dk.len() == 32 && dk.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(bad("device_key must be 32 hex characters"));
            }
            if session_id.is_none() && device_key.is_none() {
                return Err(bad("either session_id or device_key is required"));
            }
            Ok(())
        }
        Request::RestoreDevicePolicy {
            session_id,
            device_key,
        } => {
            if let Some(sid) = session_id
                && !(sid.len() == 16 && sid.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(bad("session_id must be 16 hex characters"));
            }
            if let Some(dk) = device_key
                && !(dk.len() == 32 && dk.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(bad("device_key must be 32 hex characters"));
            }
            Ok(())
        }
        Request::VerifyEnforcementApplied { session_id }
        | Request::VerifyEnforcementRollback { session_id }
        | Request::CancelEnforcementSession { session_id } => {
            if session_id.len() == 16 && session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(bad("session_id must be 16 hex characters"))
            }
        }
        Request::ExplainDevice { device_key }
        | Request::GetPolicyChecklist { device_key, .. }
        | Request::PrepareEnforcementSession { device_key, .. } => {
            if device_key.len() == 32 && device_key.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(bad("device_key must be 32 hex characters"))
            }
        }
        Request::ListBlocked { limit: l } => limit(*l, 1000),
        Request::ListPolicyChanges { limit: l } => limit(*l, 1000),
        Request::ListEvents { query: q } | Request::ExportEvents { query: q, .. } => query(q),
        Request::AddManufacturer { input, .. } => manufacturer(input),
        Request::UpdateManufacturer { id, input, .. } => {
            slug("id", id)?;
            manufacturer(input)
        }
        Request::RemoveManufacturer { id, .. }
        | Request::SetManufacturerAllowed { id, .. }
        | Request::SetManufacturerDenied { id, .. }
        | Request::SetRuleEnabled { id, .. } => slug("id", id),
        Request::UpdateSettings { settings: s } => settings(s),
        Request::ListBackups => Ok(()),
        Request::SetWorkstationId { workstation_id, .. } => {
            if (1..=64).contains(&workstation_id.len())
                && workstation_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                Ok(())
            } else {
                Err(bad("workstation_id must match [A-Za-z0-9_-]{1,64}"))
            }
        }
        Request::PrepareRestore { file_name } => {
            if parse_backup_file_name(file_name).is_some() {
                Ok(())
            } else {
                Err(bad(
                    "file_name must be a RustWard backup file name, not a path",
                ))
            }
        }
        Request::ApplyRestore { restore_id, .. } => {
            if restore_id.len() == 32 && restore_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(bad("restore_id must be 32 hex characters"))
            }
        }
        Request::GetCompoundPolicyPlan | Request::RollbackCompoundPolicy => Ok(()),
        Request::RecoverDevice { device_key } => {
            if device_key.len() == 32 && device_key.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(())
            } else {
                Err(bad("device_key must be 32 hex characters"))
            }
        }
        Request::ApplyCompoundPolicy {
            expected_policy_version,
            ..
        }
        | Request::SetEnforcementMode {
            expected_policy_version,
            ..
        } => {
            if *expected_policy_version == 0 {
                Err(bad("expected_policy_version must be at least 1"))
            } else {
                Ok(())
            }
        }
        Request::ApplyBulkManufacturers {
            selected_brand_ids,
            expected_policy_version,
            ..
        }
        | Request::ApplyAllowlistSelection {
            allowed_brand_ids: selected_brand_ids,
            expected_policy_version,
            ..
        } => {
            if *expected_policy_version == 0 {
                return Err(bad("expected_policy_version must be at least 1"));
            }
            if selected_brand_ids.len() > 512 {
                return Err(bad("too many selected brand IDs"));
            }
            for id in selected_brand_ids {
                slug("brand_id", id)?;
            }
            Ok(())
        }
        Request::PreviewBulkManufacturers {
            selected_brand_ids, ..
        } => {
            if selected_brand_ids.len() > 512 {
                return Err(bad("too many selected brand IDs"));
            }
            for id in selected_brand_ids {
                slug("brand_id", id)?;
            }
            Ok(())
        }
        Request::VerifyBrandHardwareId {
            brand_id,
            hardware_id,
            source,
        } => {
            slug("brand_id", brand_id)?;
            non_empty_text("source", source, MAX_TEXT_LEN)?;
            rustward_enforcement::compound_policy::validate_hardware_id(hardware_id).map_err(bad)
        }
        Request::GetAuthStatus
        | Request::Logout
        | Request::LockSession
        | Request::HeartbeatSession
        | Request::ListAppUsers
        | Request::VerifyAuditChain
        | Request::GetAboutInfo => Ok(()),
        Request::GetNotificationFeed { after_event_id } => {
            if after_event_id.is_some_and(|id| id < 0) {
                Err(bad("after_event_id must be non-negative"))
            } else {
                Ok(())
            }
        }
        Request::QueryAuditEvents { query: q } => query(q),
        Request::SetupInitialAdmin {
            username,
            display_name,
            password,
        } => {
            non_empty_text("username", username, 64)?;
            non_empty_text("display_name", display_name, 80)?;
            validate_secret_input("password", password)
        }
        Request::Login { username, password }
        | Request::VerifyExitAuthorization { username, password } => {
            non_empty_text("username", username, 64)?;
            validate_secret_input("password", password)
        }
        Request::ChangePassword {
            current_password,
            new_password,
        } => {
            validate_secret_input("current_password", current_password)?;
            validate_secret_input("new_password", new_password)
        }
        Request::ResetPasswordWithRecovery {
            username,
            recovery_key,
            new_password,
        } => {
            non_empty_text("username", username, 64)?;
            validate_secret_input("recovery_key", recovery_key)?;
            validate_secret_input("new_password", new_password)
        }
        Request::CreateAppUser {
            username,
            display_name,
            role,
            password,
        } => {
            non_empty_text("username", username, 64)?;
            non_empty_text("display_name", display_name, 80)?;
            if !["admin", "read_only"].contains(&role.as_str()) {
                return Err(bad("role must be admin or read_only"));
            }
            validate_secret_input("password", password)
        }
        Request::DeleteAppUser { username } => non_empty_text("username", username, 64),
    }
}

/// Parse `rustward-backup-<ms>.db` / `rustward-pre-restore-<ms>.db`.
/// Returns `(kind, created_ms)`. Anything else — including any path
/// separator, `..`, drive letter or alternate data stream — is rejected.
#[must_use]
pub fn parse_backup_file_name(name: &str) -> Option<(&'static str, i64)> {
    let (kind, rest) = match name.strip_prefix("rustward-backup-") {
        Some(r) => ("manual", r),
        None => ("pre_restore", name.strip_prefix("rustward-pre-restore-")?),
    };
    let digits = rest.strip_suffix(".db")?;
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((kind, digits.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustward_core::catalog::{BrandIdentifier, Verification};

    fn input(name: &str) -> ManufacturerInput {
        ManufacturerInput {
            id: None,
            display_name: name.into(),
            aliases: vec![],
            identifiers: vec![],
            notes: None,
        }
    }

    #[test]
    fn backup_file_names_cannot_escape_the_backup_directory() {
        assert_eq!(
            parse_backup_file_name("rustward-backup-1793836800000.db"),
            Some(("manual", 1_793_836_800_000))
        );
        assert_eq!(
            parse_backup_file_name("rustward-pre-restore-5.db"),
            Some(("pre_restore", 5))
        );
        for bad in [
            "",
            "rustward-backup-.db",
            "rustward-backup-12.db.exe",
            "rustward-backup-12.db:stream",
            "..\\rustward-backup-1.db",
            "../rustward-backup-1.db",
            "C:\\x\\rustward-backup-1.db",
            "rustward-backup-1/../../x.db",
            "rustward-backup-١٢.db",
            "rustward-backup-99999999999999999.db",
            "RUSTWARD-BACKUP-1.DB",
            "other.db",
        ] {
            assert!(parse_backup_file_name(bad).is_none(), "{bad:?}");
            assert!(
                validate_request(&Request::PrepareRestore {
                    file_name: bad.into()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn workstation_ids_are_validated() {
        let ok = |w: &str| {
            validate_request(&Request::SetWorkstationId {
                workstation_id: w.into(),
                expected_policy_version: 1,
            })
            .is_ok()
        };
        assert!(ok("PC-02") && ok("lab_pc_7"));
        assert!(!ok("") && !ok("PC 02") && !ok("PC/02") && !ok("İSTASYON") && !ok(&"a".repeat(65)));
    }

    #[test]
    fn rejects_bad_fields() {
        let cases = [
            Request::ExplainDevice {
                device_key: "../etc".into(),
            },
            Request::ListBlocked { limit: 0 },
            Request::ListPolicyChanges { limit: 100_000 },
            Request::ListEvents {
                query: EventQuery {
                    min_severity: Some("debug".into()),
                    ..EventQuery::default()
                },
            },
            Request::ListEvents {
                query: EventQuery {
                    kind: Some("DROP TABLE".into()),
                    ..EventQuery::default()
                },
            },
            Request::ListEvents {
                query: EventQuery {
                    since_ms: Some(10),
                    until_ms: Some(5),
                    ..EventQuery::default()
                },
            },
            Request::RemoveManufacturer {
                id: "Sandisk Corp".into(),
                expected_policy_version: 1,
            },
            Request::AddManufacturer {
                input: input(""),
                allowed: true,
                expected_policy_version: 1,
            },
            Request::AddManufacturer {
                input: input("a\u{0}b"),
                allowed: true,
                expected_policy_version: 1,
            },
            Request::AddManufacturer {
                input: ManufacturerInput {
                    identifiers: vec![BrandIdentifier {
                        kind: IdentifierKind::UsbVid,
                        value: "78".into(),
                        verification: Verification::Unverified,
                        source: "x".into(),
                    }],
                    ..input("Acme")
                },
                allowed: true,
                expected_policy_version: 1,
            },
            Request::UpdateSettings {
                settings: SettingsView {
                    theme: "neon".into(),
                    ..SettingsView::default()
                },
            },
        ];
        for c in cases {
            let e = validate_request(&c).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidRequest, "{c:?}");
        }
    }

    #[test]
    fn accepts_good_fields() {
        for c in [
            Request::ExplainDevice {
                device_key: "0123456789abcdef0123456789ABCDEF".into(),
            },
            Request::ListEvents {
                query: EventQuery {
                    text: Some("sandisk".into()),
                    limit: Some(50),
                    ..EventQuery::default()
                },
            },
            Request::AddManufacturer {
                input: input("Encrypted USB"),
                allowed: true,
                expected_policy_version: 3,
            },
            Request::SetRuleEnabled {
                id: "tubitak".into(),
                enabled: false,
                expected_policy_version: 3,
            },
        ] {
            validate_request(&c).unwrap();
        }
    }
}
