//! Explicit enforcement lifecycle.
//!
//! One typed state answers "where is this workstation between a policy idea
//! and Windows actually refusing a device?". The state is **derived from
//! evidence**, never set by a button: [`derive`] maps a small set of observed
//! facts to exactly one [`LifecycleState`].
//!
//! The rules the rest of the product relies on:
//!
//! - a prepared policy is not an applied policy;
//! - an applied policy is not a verified policy;
//! - a verified policy is not verified protection until Windows is observed
//!   refusing a connected device ([`LifecycleState::VerifiedEnforced`]);
//! - a historical denial is not a current denial (only `denied_now` counts);
//! - a working service connection proves nothing about Windows.
//!
//! [`DeviceAccessState`] does the same per device: it separates "Windows
//! refused the installation" from "read/write access was tested", which this
//! build never does by itself.

use serde::{Deserialize, Serialize};

use crate::observer::{CM_PROB_FAILED_INSTALL, CM_PROB_NOT_CONFIGURED};

/// The enforcement lifecycle of the workstation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    /// RustWard's decisions are evaluations only; Windows restricts nothing.
    Simulation,
    /// The manufacturer rules changed and nothing has been prepared for
    /// Windows yet.
    PolicyDraft,
    /// A change is prepared (previous Windows policy saved, expected policy
    /// computed) and RustWard can apply it after confirmation.
    Prepared,
    /// A change is prepared and only the administrator can make it, by hand,
    /// in Windows.
    AwaitingAdministrator,
    /// Windows contains restriction rules, but reading them back does not
    /// (yet) equal the policy RustWard expects.
    Applied,
    /// Windows contains exactly the expected policy; no connected device has
    /// been observed refused yet.
    VerificationPending,
    /// Windows contains exactly the expected policy and currently refuses the
    /// installation of at least one connected device.
    VerifiedEnforced,
    /// The policy is in Windows but the evidence contradicts it: a device the
    /// policy denies is usable, or the policy matches neither the previous
    /// nor the expected state.
    VerificationFailed,
    /// A rollback was started or made; Windows is not yet confirmed to be
    /// back at the saved previous policy.
    RollbackPending,
    /// Windows was read back and equals the saved previous policy.
    RolledBack,
    /// The Windows policy cannot be read; nothing can be claimed.
    Unknown,
}

impl LifecycleState {
    /// All states, in the order the UI shows the main path.
    pub const ALL: [Self; 11] = [
        Self::Simulation,
        Self::PolicyDraft,
        Self::Prepared,
        Self::AwaitingAdministrator,
        Self::Applied,
        Self::VerificationPending,
        Self::VerifiedEnforced,
        Self::VerificationFailed,
        Self::RollbackPending,
        Self::RolledBack,
        Self::Unknown,
    ];

    /// Stable code used in IPC and in the audit trail.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Simulation => "simulation",
            Self::PolicyDraft => "policy_draft",
            Self::Prepared => "prepared",
            Self::AwaitingAdministrator => "awaiting_administrator",
            Self::Applied => "applied",
            Self::VerificationPending => "verification_pending",
            Self::VerifiedEnforced => "verified_enforced",
            Self::VerificationFailed => "verification_failed",
            Self::RollbackPending => "rollback_pending",
            Self::RolledBack => "rolled_back",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a stable code.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.code() == code)
    }

    /// The only state in which the product may say a device is being kept
    /// out by Windows.
    #[must_use]
    pub fn is_verified_enforcement(self) -> bool {
        self == Self::VerifiedEnforced
    }

    /// Turkish label.
    #[must_use]
    pub fn label_tr(self) -> &'static str {
        match self {
            Self::Simulation => "Simülasyon — Windows hiçbir şeyi kısıtlamıyor",
            Self::PolicyDraft => "Politika taslağı — Windows'a hazırlanmadı",
            Self::Prepared => "Hazırlandı — uygulanmadı",
            Self::AwaitingAdministrator => "Yönetici bekleniyor — uygulanmadı",
            Self::Applied => "Uygulandı — doğrulanmadı",
            Self::VerificationPending => "Politika doğrulandı — cihaz engeli bekleniyor",
            Self::VerifiedEnforced => "Windows engeli doğrulandı",
            Self::VerificationFailed => "Doğrulama başarısız",
            Self::RollbackPending => "Geri alma bekliyor — doğrulanmadı",
            Self::RolledBack => "Geri alındı ve doğrulandı",
            Self::Unknown => "Bilinmiyor — Windows politikası okunamadı",
        }
    }

    /// English label.
    #[must_use]
    pub fn label_en(self) -> &'static str {
        match self {
            Self::Simulation => "Simulation — Windows restricts nothing",
            Self::PolicyDraft => "Policy draft — not prepared for Windows",
            Self::Prepared => "Prepared — not applied",
            Self::AwaitingAdministrator => "Awaiting administrator — not applied",
            Self::Applied => "Applied — not verified",
            Self::VerificationPending => "Policy verified — device denial pending",
            Self::VerifiedEnforced => "Windows denial verified",
            Self::VerificationFailed => "Verification failed",
            Self::RollbackPending => "Rollback pending — not verified",
            Self::RolledBack => "Rolled back and verified",
            Self::Unknown => "Unknown — Windows policy unreadable",
        }
    }
}

/// State of an administrator session (the guided workflow).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionFact {
    /// No session is open.
    None,
    /// Prepared; Windows still equals the saved previous policy.
    PreparedUnchanged,
    /// Windows equals the expected policy of the session.
    MatchesExpected,
    /// Windows equals neither the previous nor the expected policy.
    MatchesNeither,
    /// The policy was applied earlier and Windows is back at the previous
    /// policy; the rollback has not been verified.
    BackAtBaselineUnverified,
    /// A rollback verification failed: Windows differs from the previous
    /// policy.
    RollbackMismatch,
}

/// Everything [`derive`] is allowed to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleFacts {
    /// Policy and device facts come from Windows (not from a preview
    /// fixture).
    pub windows_evidence: bool,
    /// The Windows policy could be read.
    pub policy_readable: bool,
    /// Windows contains at least one Device Installation Restriction rule.
    pub restrictions_present: bool,
    /// RustWard's rules differ from what is approved or applied.
    pub draft_pending: bool,
    /// Administrator session state.
    pub session: SessionFact,
    /// RustWard itself could apply a prepared change (automatic application
    /// is on and usable); otherwise the administrator must act in Windows.
    pub application_available: bool,
    /// Reading Windows back equals the policy RustWard expects.
    pub read_back_matches: bool,
    /// Connected devices whose installation Windows refuses right now.
    pub denied_now: u32,
    /// A device the policy denies is usable or in an unknown state, or
    /// Windows holds a conflicting rule.
    pub contradiction: bool,
    /// A rollback was started and not yet verified.
    pub rollback_started: bool,
    /// The most recent enforcement action was a verified rollback.
    pub rollback_verified: bool,
}

impl LifecycleFacts {
    /// Facts of a preview (no Windows evidence at all).
    #[must_use]
    pub fn preview() -> Self {
        Self {
            windows_evidence: false,
            policy_readable: false,
            restrictions_present: false,
            draft_pending: false,
            session: SessionFact::None,
            application_available: false,
            read_back_matches: false,
            denied_now: 0,
            contradiction: false,
            rollback_started: false,
            rollback_verified: false,
        }
    }
}

/// Derive the lifecycle state. Total and deterministic: the same facts always
/// give the same state, and no combination yields
/// [`LifecycleState::VerifiedEnforced`] without a current Windows denial and
/// a matching read-back.
#[must_use]
pub fn derive(f: &LifecycleFacts) -> LifecycleState {
    use LifecycleState as S;
    if !f.windows_evidence {
        return S::Simulation;
    }
    if !f.policy_readable {
        return S::Unknown;
    }
    match f.session {
        SessionFact::RollbackMismatch | SessionFact::BackAtBaselineUnverified => {
            return S::RollbackPending;
        }
        SessionFact::MatchesNeither => return S::VerificationFailed,
        SessionFact::PreparedUnchanged => {
            return if f.application_available {
                S::Prepared
            } else {
                S::AwaitingAdministrator
            };
        }
        SessionFact::MatchesExpected => {
            return if f.contradiction {
                S::VerificationFailed
            } else if f.denied_now > 0 {
                S::VerifiedEnforced
            } else {
                S::VerificationPending
            };
        }
        SessionFact::None => {}
    }
    if f.restrictions_present {
        if f.rollback_started {
            return S::RollbackPending;
        }
        if !f.read_back_matches {
            return S::Applied;
        }
        if f.contradiction {
            return S::VerificationFailed;
        }
        return if f.denied_now > 0 {
            S::VerifiedEnforced
        } else {
            S::VerificationPending
        };
    }
    if f.rollback_started {
        S::RollbackPending
    } else if f.rollback_verified {
        S::RolledBack
    } else if f.draft_pending {
        S::PolicyDraft
    } else {
        S::Simulation
    }
}

/// Whether a change of state follows the workflow RustWard drives. A change
/// that does not (for example `Simulation` → `VerifiedEnforced` because
/// somebody edited Group Policy by hand) is still recorded, flagged as made
/// outside the workflow.
#[must_use]
pub fn is_workflow_transition(from: LifecycleState, to: LifecycleState) -> bool {
    use LifecycleState as S;
    if from == to {
        return true;
    }
    // Losing or regaining the ability to read Windows can happen anywhere.
    if from == S::Unknown || to == S::Unknown {
        return true;
    }
    match from {
        S::Simulation | S::RolledBack => matches!(
            to,
            S::PolicyDraft | S::Prepared | S::AwaitingAdministrator | S::Simulation
        ),
        S::PolicyDraft => matches!(
            to,
            S::Simulation
                | S::Prepared
                | S::AwaitingAdministrator
                | S::Applied
                | S::VerificationPending
                | S::VerifiedEnforced
                | S::VerificationFailed
        ),
        S::Prepared | S::AwaitingAdministrator => matches!(
            to,
            S::Prepared
                | S::AwaitingAdministrator
                | S::Applied
                | S::VerificationPending
                | S::VerifiedEnforced
                | S::VerificationFailed
                | S::Simulation
                | S::PolicyDraft
        ),
        S::Applied | S::VerificationPending | S::VerifiedEnforced | S::VerificationFailed => {
            matches!(
                to,
                S::Applied
                    | S::VerificationPending
                    | S::VerifiedEnforced
                    | S::VerificationFailed
                    | S::RollbackPending
                    | S::RolledBack
            )
        }
        S::RollbackPending => matches!(
            to,
            S::RolledBack | S::Simulation | S::PolicyDraft | S::Applied | S::VerificationFailed
        ),
        S::Unknown => true,
    }
}

/// What is known about access to one device. Several states apply at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAccessState {
    /// Windows reports the device as connected.
    Detected,
    /// Not connected (or presence unknown): nothing can be said about access.
    NotConnected,
    /// A storage driver is installed and started for the device.
    InstallationAllowed,
    /// Connected, a live Windows prevent rule matches, and Windows did not
    /// install the device (Code 1 or 28).
    InstallationDeniedByWindows,
    /// The driver is not working for a reason that is not a matching
    /// restriction rule. Not a RustWard block.
    DriverFailedOtherReason,
    /// No disk driver is running for the device, so Windows exposes no disk
    /// or volume through it.
    Inaccessible,
    /// A disk driver is running; Windows can expose the device as a disk.
    /// Whether files can be read or written was not tested.
    AccessibleUntested,
    /// Reading from the device was not tested by RustWard.
    ReadNotTested,
    /// Writing to the device was not tested by RustWard.
    WriteNotTested,
}

impl DeviceAccessState {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::NotConnected => "not_connected",
            Self::InstallationAllowed => "installation_allowed",
            Self::InstallationDeniedByWindows => "installation_denied_by_windows",
            Self::DriverFailedOtherReason => "driver_failed_other_reason",
            Self::Inaccessible => "inaccessible",
            Self::AccessibleUntested => "accessible_untested",
            Self::ReadNotTested => "read_not_tested",
            Self::WriteNotTested => "write_not_tested",
        }
    }
}

/// Derive the access states of one device from what Windows reports.
///
/// `rule_prevents` is the outcome of the live Windows policy for the device.
/// RustWard never opens the device, so read and write are always reported as
/// not tested: an installation denial (Code 1 / Code 28) is evidence that no
/// disk driver runs, not a tested read/write denial.
#[must_use]
pub fn device_access_states(
    present: Option<bool>,
    problem_code: Option<u32>,
    driver_installed: Option<bool>,
    rule_prevents: bool,
) -> Vec<DeviceAccessState> {
    use DeviceAccessState as A;
    let mut out = Vec::with_capacity(4);
    if present != Some(true) {
        out.push(A::NotConnected);
        out.push(A::ReadNotTested);
        out.push(A::WriteNotTested);
        return out;
    }
    out.push(A::Detected);
    let not_installed = matches!(
        problem_code,
        Some(CM_PROB_NOT_CONFIGURED | CM_PROB_FAILED_INSTALL)
    );
    let other_problem = problem_code.is_some_and(|c| c != 0) && !not_installed;
    if not_installed && rule_prevents {
        out.push(A::InstallationDeniedByWindows);
        out.push(A::Inaccessible);
    } else if not_installed || other_problem {
        out.push(A::DriverFailedOtherReason);
        out.push(A::Inaccessible);
    } else if driver_installed == Some(true) {
        out.push(A::InstallationAllowed);
        out.push(A::AccessibleUntested);
    }
    out.push(A::ReadNotTested);
    out.push(A::WriteNotTested);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live() -> LifecycleFacts {
        LifecycleFacts {
            windows_evidence: true,
            policy_readable: true,
            ..LifecycleFacts::preview()
        }
    }

    #[test]
    fn codes_are_unique_and_round_trip() {
        let mut seen = std::collections::BTreeSet::new();
        for s in LifecycleState::ALL {
            assert!(seen.insert(s.code()), "duplicate code {}", s.code());
            assert_eq!(LifecycleState::from_code(s.code()), Some(s));
            assert!(!s.label_tr().is_empty() && !s.label_en().is_empty());
        }
        assert_eq!(LifecycleState::from_code("protection_active"), None);
    }

    #[test]
    fn a_preview_is_always_simulation() {
        let mut f = LifecycleFacts::preview();
        f.restrictions_present = true;
        f.read_back_matches = true;
        f.denied_now = 3;
        assert_eq!(derive(&f), LifecycleState::Simulation);
    }

    #[test]
    fn an_unreadable_policy_is_unknown_not_inactive() {
        let mut f = live();
        f.policy_readable = false;
        f.denied_now = 1;
        assert_eq!(derive(&f), LifecycleState::Unknown);
    }

    #[test]
    fn nothing_in_windows_is_simulation_or_draft() {
        let mut f = live();
        assert_eq!(derive(&f), LifecycleState::Simulation);
        f.draft_pending = true;
        assert_eq!(derive(&f), LifecycleState::PolicyDraft);
    }

    #[test]
    fn prepared_is_not_applied() {
        let mut f = live();
        f.session = SessionFact::PreparedUnchanged;
        assert_eq!(derive(&f), LifecycleState::AwaitingAdministrator);
        f.application_available = true;
        assert_eq!(derive(&f), LifecycleState::Prepared);
    }

    #[test]
    fn applied_is_not_verified() {
        let mut f = live();
        f.restrictions_present = true;
        assert_eq!(derive(&f), LifecycleState::Applied);
        // Even a currently denied device does not verify a policy that does
        // not read back as expected.
        f.denied_now = 1;
        assert_eq!(derive(&f), LifecycleState::Applied);
    }

    #[test]
    fn a_verified_policy_without_a_denied_device_is_pending() {
        let mut f = live();
        f.restrictions_present = true;
        f.read_back_matches = true;
        assert_eq!(derive(&f), LifecycleState::VerificationPending);
        f.session = SessionFact::MatchesExpected;
        assert_eq!(derive(&f), LifecycleState::VerificationPending);
    }

    #[test]
    fn only_a_current_denial_with_a_matching_read_back_is_verified() {
        let mut f = live();
        f.restrictions_present = true;
        f.read_back_matches = true;
        f.denied_now = 1;
        assert_eq!(derive(&f), LifecycleState::VerifiedEnforced);
        f.contradiction = true;
        assert_eq!(derive(&f), LifecycleState::VerificationFailed);
    }

    #[test]
    fn verified_enforced_always_needs_evidence() {
        // Exhaustive over the boolean facts and session states.
        let sessions = [
            SessionFact::None,
            SessionFact::PreparedUnchanged,
            SessionFact::MatchesExpected,
            SessionFact::MatchesNeither,
            SessionFact::BackAtBaselineUnverified,
            SessionFact::RollbackMismatch,
        ];
        for bits in 0u32..(1 << 9) {
            let b = |i: u32| bits & (1 << i) != 0;
            for session in sessions {
                for denied_now in [0u32, 2] {
                    let f = LifecycleFacts {
                        windows_evidence: b(0),
                        policy_readable: b(1),
                        restrictions_present: b(2),
                        draft_pending: b(3),
                        session,
                        application_available: b(4),
                        read_back_matches: b(5),
                        denied_now,
                        contradiction: b(6),
                        rollback_started: b(7),
                        rollback_verified: b(8),
                    };
                    if derive(&f) == LifecycleState::VerifiedEnforced {
                        assert!(f.windows_evidence && f.policy_readable, "{f:?}");
                        assert!(f.denied_now > 0, "{f:?}");
                        assert!(!f.contradiction, "{f:?}");
                        assert!(
                            f.session == SessionFact::MatchesExpected
                                || (f.restrictions_present && f.read_back_matches),
                            "{f:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_session_that_matches_nothing_fails_verification() {
        let mut f = live();
        f.session = SessionFact::MatchesNeither;
        f.denied_now = 1;
        assert_eq!(derive(&f), LifecycleState::VerificationFailed);
    }

    #[test]
    fn rollback_is_pending_until_it_is_verified() {
        let mut f = live();
        f.session = SessionFact::BackAtBaselineUnverified;
        assert_eq!(derive(&f), LifecycleState::RollbackPending);
        f.session = SessionFact::RollbackMismatch;
        assert_eq!(derive(&f), LifecycleState::RollbackPending);
        f.session = SessionFact::None;
        f.rollback_started = true;
        f.restrictions_present = true;
        assert_eq!(derive(&f), LifecycleState::RollbackPending);
        f.rollback_started = false;
        f.restrictions_present = false;
        f.rollback_verified = true;
        f.draft_pending = true;
        assert_eq!(derive(&f), LifecycleState::RolledBack);
    }

    #[test]
    fn out_of_band_changes_are_not_workflow_transitions() {
        use LifecycleState as S;
        assert!(!is_workflow_transition(S::Simulation, S::VerifiedEnforced));
        assert!(!is_workflow_transition(S::Simulation, S::Applied));
        assert!(!is_workflow_transition(S::VerifiedEnforced, S::Simulation));
        assert!(is_workflow_transition(
            S::AwaitingAdministrator,
            S::VerificationPending
        ));
        assert!(is_workflow_transition(
            S::VerificationPending,
            S::VerifiedEnforced
        ));
        assert!(is_workflow_transition(
            S::VerifiedEnforced,
            S::RollbackPending
        ));
        assert!(is_workflow_transition(S::RollbackPending, S::RolledBack));
        assert!(is_workflow_transition(S::Unknown, S::VerifiedEnforced));
    }

    #[test]
    fn code_1_alone_is_not_a_windows_denial() {
        use DeviceAccessState as A;
        // Code 28 with no matching rule: a driver problem, not a block.
        let s = device_access_states(Some(true), Some(28), None, false);
        assert!(s.contains(&A::DriverFailedOtherReason));
        assert!(!s.contains(&A::InstallationDeniedByWindows));
        // With a matching rule it is an installation denial …
        let s = device_access_states(Some(true), Some(1), None, true);
        assert!(s.contains(&A::InstallationDeniedByWindows));
        assert!(s.contains(&A::Inaccessible));
        // … and read/write are still untested.
        assert!(s.contains(&A::ReadNotTested) && s.contains(&A::WriteNotTested));
    }

    #[test]
    fn a_working_device_is_accessible_but_untested() {
        use DeviceAccessState as A;
        let s = device_access_states(Some(true), Some(0), Some(true), false);
        assert_eq!(
            s,
            vec![
                A::Detected,
                A::InstallationAllowed,
                A::AccessibleUntested,
                A::ReadNotTested,
                A::WriteNotTested
            ]
        );
        // A matching rule on an already-installed device changes nothing.
        let s = device_access_states(Some(true), None, Some(true), true);
        assert!(s.contains(&A::AccessibleUntested));
        assert!(!s.contains(&A::InstallationDeniedByWindows));
    }

    #[test]
    fn a_disconnected_device_is_never_denied() {
        use DeviceAccessState as A;
        let s = device_access_states(Some(false), Some(28), None, true);
        assert_eq!(
            s,
            vec![A::NotConnected, A::ReadNotTested, A::WriteNotTested]
        );
        let s = device_access_states(None, Some(1), None, true);
        assert!(s.contains(&A::NotConnected));
    }

    #[test]
    fn other_problem_codes_are_driver_failures() {
        use DeviceAccessState as A;
        let s = device_access_states(Some(true), Some(10), Some(true), true);
        assert!(s.contains(&A::DriverFailedOtherReason));
        assert!(!s.contains(&A::InstallationAllowed));
    }
}
