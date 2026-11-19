//! Transactional model of the Windows Device Installation Restrictions
//! values that RustWard manages.
//!
//! Pure logic, no Windows calls. The Windows writer
//! (`rustward-windows::gpo_writer`) reads a [`RestrictionsSnapshot`] from the
//! Local Group Policy store, asks this module what to write, executes the
//! resulting [`WriteOp`]s inside one policy edit session and compares the
//! read-back with the expected snapshot.
//!
//! Design rules (security finding S-7):
//! * Only the fixed value names in [`FlagName`] and the fixed list subkeys in
//!   [`ListName`] are ever read for change or written. Nothing else under the
//!   Restrictions key is touched, and the key itself is only removed when it
//!   is empty and RustWard created it.
//! * A list is never deleted and rewritten. RustWard adds its own entries
//!   under free value names and, on rollback, removes exactly those entries
//!   — and only when their data is still what RustWard wrote.
//! * A flag is only recorded as changed when RustWard changed it, together
//!   with its exact previous value (type and bytes) or its absence. Rollback
//!   restores that, and leaves alone a flag that someone else changed since.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Restrictions key, relative to the machine policy root.
pub const RESTRICTIONS_KEY: &str =
    r"Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions";

/// Registry value type `REG_SZ`.
pub const REG_SZ: u32 = 1;
/// Registry value type `REG_EXPAND_SZ`.
pub const REG_EXPAND_SZ: u32 = 2;
/// Registry value type `REG_DWORD`.
pub const REG_DWORD: u32 = 4;
/// Registry value type `REG_QWORD`.
pub const REG_QWORD: u32 = 11;

/// Largest value data RustWard reads or restores (bytes).
pub const MAX_VALUE_BYTES: usize = 4096;
/// Largest number of entries RustWard accepts in one list.
pub const MAX_LIST_ENTRIES: usize = 2048;

/// The list policies under the Restrictions key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListName {
    /// `DenyDeviceIDs` — prevent installation by hardware / compatible ID.
    DenyDeviceIds,
    /// `AllowDeviceIDs` — allow installation by hardware / compatible ID.
    AllowDeviceIds,
    /// `DenyInstanceIDs` — prevent installation by device instance ID.
    DenyInstanceIds,
    /// `AllowInstanceIDs` — allow installation by device instance ID.
    AllowInstanceIds,
}

impl ListName {
    /// Every managed list.
    pub const ALL: [Self; 4] = [
        Self::DenyDeviceIds,
        Self::AllowDeviceIds,
        Self::DenyInstanceIds,
        Self::AllowInstanceIds,
    ];

    /// Subkey name (and the name of the enabling value).
    #[must_use]
    pub const fn key_name(self) -> &'static str {
        match self {
            Self::DenyDeviceIds => "DenyDeviceIDs",
            Self::AllowDeviceIds => "AllowDeviceIDs",
            Self::DenyInstanceIds => "DenyInstanceIDs",
            Self::AllowInstanceIds => "AllowInstanceIDs",
        }
    }

    /// The value that enables this list policy.
    #[must_use]
    pub const fn enabling_flag(self) -> FlagName {
        match self {
            Self::DenyDeviceIds => FlagName::DenyDeviceIds,
            Self::AllowDeviceIds => FlagName::AllowDeviceIds,
            Self::DenyInstanceIds => FlagName::DenyInstanceIds,
            Self::AllowInstanceIds => FlagName::AllowInstanceIds,
        }
    }

    /// The "also apply to installed devices" value, for deny lists.
    #[must_use]
    pub const fn retroactive_flag(self) -> Option<FlagName> {
        match self {
            Self::DenyDeviceIds => Some(FlagName::DenyDeviceIdsRetroactive),
            Self::DenyInstanceIds => Some(FlagName::DenyInstanceIdsRetroactive),
            Self::AllowDeviceIds | Self::AllowInstanceIds => None,
        }
    }

    /// Find by subkey name, case-insensitively (the registry is).
    #[must_use]
    pub fn from_key_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|l| l.key_name().eq_ignore_ascii_case(name))
    }

    /// An allow list.
    #[must_use]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::AllowDeviceIds | Self::AllowInstanceIds)
    }
}

/// The scalar values under the Restrictions key that RustWard manages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagName {
    /// `DenyDeviceIDs` (enables the device ID deny list).
    DenyDeviceIds,
    /// `DenyDeviceIDsRetroactive`.
    DenyDeviceIdsRetroactive,
    /// `AllowDeviceIDs` (enables the device ID allow list).
    AllowDeviceIds,
    /// `AllowDenyLayered` (layered order of evaluation).
    AllowDenyLayered,
    /// `DenyInstanceIDs` (enables the instance ID deny list).
    DenyInstanceIds,
    /// `DenyInstanceIDsRetroactive`.
    DenyInstanceIdsRetroactive,
    /// `AllowInstanceIDs` (enables the instance ID allow list).
    AllowInstanceIds,
}

impl FlagName {
    /// Every managed flag.
    pub const ALL: [Self; 7] = [
        Self::DenyDeviceIds,
        Self::DenyDeviceIdsRetroactive,
        Self::AllowDeviceIds,
        Self::AllowDenyLayered,
        Self::DenyInstanceIds,
        Self::DenyInstanceIdsRetroactive,
        Self::AllowInstanceIds,
    ];

    /// Registry value name.
    #[must_use]
    pub const fn value_name(self) -> &'static str {
        match self {
            Self::DenyDeviceIds => "DenyDeviceIDs",
            Self::DenyDeviceIdsRetroactive => "DenyDeviceIDsRetroactive",
            Self::AllowDeviceIds => "AllowDeviceIDs",
            Self::AllowDenyLayered => "AllowDenyLayered",
            Self::DenyInstanceIds => "DenyInstanceIDs",
            Self::DenyInstanceIdsRetroactive => "DenyInstanceIDsRetroactive",
            Self::AllowInstanceIds => "AllowInstanceIDs",
        }
    }

    /// Find by value name, case-insensitively.
    #[must_use]
    pub fn from_value_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|f| f.value_name().eq_ignore_ascii_case(name))
    }
}

/// One registry value, exactly: its type and its bytes (hex in JSON so that
/// the durable baseline survives any data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegValue {
    /// Registry type (`REG_SZ` = 1, `REG_DWORD` = 4, …).
    pub kind: u32,
    /// Data bytes, lower-case hex.
    pub data_hex: String,
}

impl RegValue {
    /// From raw bytes.
    #[must_use]
    pub fn from_bytes(kind: u32, data: &[u8]) -> Self {
        use std::fmt::Write as _;
        let mut data_hex = String::with_capacity(data.len() * 2);
        for b in data {
            let _ = write!(data_hex, "{b:02x}");
        }
        Self { kind, data_hex }
    }

    /// A `REG_DWORD`.
    #[must_use]
    pub fn dword(v: u32) -> Self {
        Self::from_bytes(REG_DWORD, &v.to_le_bytes())
    }

    /// A `REG_SZ` (UTF-16LE with terminating NUL, as Windows stores it).
    #[must_use]
    pub fn sz(s: &str) -> Self {
        let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
        for u in s.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        Self::from_bytes(REG_SZ, &bytes)
    }

    /// Raw bytes, or `None` if the hex is malformed.
    #[must_use]
    pub fn bytes(&self) -> Option<Vec<u8>> {
        if !self.data_hex.len().is_multiple_of(2) {
            return None;
        }
        (0..self.data_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(self.data_hex.get(i..i + 2)?, 16).ok())
            .collect()
    }

    /// The value as a DWORD, when it is one.
    #[must_use]
    pub fn as_dword(&self) -> Option<u32> {
        if self.kind != REG_DWORD {
            return None;
        }
        let b = self.bytes()?;
        let arr: [u8; 4] = b.get(..4)?.try_into().ok()?;
        Some(u32::from_le_bytes(arr))
    }

    /// The value as text, when it is a string type.
    #[must_use]
    pub fn as_text(&self) -> Option<String> {
        if self.kind != REG_SZ && self.kind != REG_EXPAND_SZ {
            return None;
        }
        let b = self.bytes()?;
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        String::from_utf16(&units).ok()
    }

    /// Short human-readable form for previews and audit records.
    #[must_use]
    pub fn display(&self) -> String {
        if let Some(d) = self.as_dword() {
            return d.to_string();
        }
        if let Some(t) = self.as_text() {
            return format!("\"{t}\"");
        }
        format!("type {} ({} bytes)", self.kind, self.data_hex.len() / 2)
    }

    /// Fit for restoring: a known type and a bounded, well-formed payload.
    #[must_use]
    pub fn is_restorable(&self) -> bool {
        matches!(self.kind, REG_SZ | REG_EXPAND_SZ | REG_DWORD | REG_QWORD)
            && self.bytes().is_some_and(|b| {
                b.len() <= MAX_VALUE_BYTES && (self.kind != REG_DWORD || b.len() == 4)
            })
    }
}

/// One list subkey as found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListState {
    /// The subkey exists.
    pub exists: bool,
    /// Value name → value, exactly as found.
    pub entries: BTreeMap<String, RegValue>,
}

impl ListState {
    /// The entry texts, upper-cased for case-insensitive comparison.
    #[must_use]
    pub fn texts_upper(&self) -> BTreeSet<String> {
        self.entries
            .values()
            .filter_map(RegValue::as_text)
            .map(|t| t.trim().to_ascii_uppercase())
            .collect()
    }
}

/// The managed part of the Restrictions key in one store (the Local Group
/// Policy store, or the effective registry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestrictionsSnapshot {
    /// The Restrictions key exists.
    pub key_exists: bool,
    /// Managed flags that are present, with their exact values.
    pub flags: BTreeMap<FlagName, RegValue>,
    /// Managed lists (absent from the map = subkey absent).
    pub lists: BTreeMap<ListName, ListState>,
    /// Values under the key that RustWard does not manage (never touched).
    pub other_values: u32,
    /// Subkeys under the key that RustWard does not manage (never touched).
    pub other_subkeys: u32,
}

impl RestrictionsSnapshot {
    /// A list, or an empty absent one.
    #[must_use]
    pub fn list(&self, l: ListName) -> ListState {
        self.lists.get(&l).cloned().unwrap_or_default()
    }

    fn is_empty_key(&self) -> bool {
        self.flags.is_empty()
            && self.other_values == 0
            && self.other_subkeys == 0
            && self.lists.values().all(|l| !l.exists)
    }
}

/// What RustWard wants in Windows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTarget {
    /// Hardware / compatible IDs to prevent.
    pub deny_device_ids: Vec<String>,
    /// Hardware / compatible IDs to allow.
    pub allow_device_ids: Vec<String>,
    /// Device instance IDs to prevent (not produced by the 1.1 policy model).
    #[serde(default)]
    pub deny_instance_ids: Vec<String>,
    /// Device instance IDs to allow (not produced by the 1.1 policy model).
    #[serde(default)]
    pub allow_instance_ids: Vec<String>,
    /// `DenyDeviceIDsRetroactive` when the device ID deny list is written.
    pub deny_device_retroactive: bool,
    /// `DenyInstanceIDsRetroactive` when the instance ID deny list is written.
    #[serde(default)]
    pub deny_instance_retroactive: bool,
}

impl PolicyTarget {
    /// Entries for one list.
    #[must_use]
    pub fn entries(&self, l: ListName) -> &[String] {
        match l {
            ListName::DenyDeviceIds => &self.deny_device_ids,
            ListName::AllowDeviceIds => &self.allow_device_ids,
            ListName::DenyInstanceIds => &self.deny_instance_ids,
            ListName::AllowInstanceIds => &self.allow_instance_ids,
        }
    }

    /// Retroactive setting for a deny list.
    #[must_use]
    pub const fn retroactive(&self, l: ListName) -> bool {
        match l {
            ListName::DenyDeviceIds => self.deny_device_retroactive,
            ListName::DenyInstanceIds => self.deny_instance_retroactive,
            ListName::AllowDeviceIds | ListName::AllowInstanceIds => false,
        }
    }

    /// Whether `AllowDenyLayered` is needed (any allow list is written).
    #[must_use]
    pub fn needs_layering(&self) -> bool {
        !self.allow_device_ids.is_empty() || !self.allow_instance_ids.is_empty()
    }

    /// Nothing to write.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        ListName::ALL.iter().all(|l| self.entries(*l).is_empty())
    }

    /// SHA-256 over a canonical form of the target and the policy revision it
    /// was compiled from. The confirmation the administrator gives is bound
    /// to this value.
    #[must_use]
    pub fn fingerprint(&self, policy_version: u64, revision_id: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"rustward-policy-target-v1\n");
        h.update(policy_version.to_le_bytes());
        h.update(revision_id.as_bytes());
        for l in ListName::ALL {
            h.update(b"\n[");
            h.update(l.key_name().as_bytes());
            h.update(b"]");
            let mut sorted: Vec<String> = self
                .entries(l)
                .iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .collect();
            sorted.sort();
            sorted.dedup();
            for s in sorted {
                h.update(b"\n");
                h.update(s.as_bytes());
            }
        }
        h.update([
            u8::from(self.deny_device_retroactive),
            u8::from(self.deny_instance_retroactive),
        ]);
        let digest = h.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

/// One step of a policy edit. The writer accepts nothing else: there is no
/// way to name another key, another value or another type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WriteOp {
    /// Create the Restrictions key.
    CreateRestrictionsKey,
    /// Create a list subkey.
    CreateList {
        /// List.
        list: ListName,
    },
    /// Write one list entry (`REG_SZ`).
    SetListEntry {
        /// List.
        list: ListName,
        /// Value name.
        name: String,
        /// Entry text.
        text: String,
    },
    /// Remove one list entry.
    DeleteListEntry {
        /// List.
        list: ListName,
        /// Value name.
        name: String,
    },
    /// Remove a list subkey when it holds nothing.
    DeleteListIfEmpty {
        /// List.
        list: ListName,
    },
    /// Write a managed flag.
    SetFlag {
        /// Flag.
        flag: FlagName,
        /// Exact value.
        value: RegValue,
    },
    /// Remove a managed flag.
    DeleteFlag {
        /// Flag.
        flag: FlagName,
    },
    /// Remove the Restrictions key when it holds nothing.
    DeleteRestrictionsKeyIfEmpty,
}

impl WriteOp {
    /// Human-readable line for previews and audit records.
    #[must_use]
    pub fn describe(&self, before: &RestrictionsSnapshot) -> String {
        match self {
            Self::CreateRestrictionsKey => "create key Restrictions".into(),
            Self::CreateList { list } => format!("create list {}", list.key_name()),
            Self::SetListEntry { list, name, text } => {
                format!("+ {}\\{name} = {text}", list.key_name())
            }
            Self::DeleteListEntry { list, name } => {
                let old = before
                    .list(*list)
                    .entries
                    .get(name)
                    .map(RegValue::display)
                    .unwrap_or_default();
                format!("- {}\\{name} {old}", list.key_name())
            }
            Self::DeleteListIfEmpty { list } => {
                format!("remove empty list {}", list.key_name())
            }
            Self::SetFlag { flag, value } => {
                let old = before
                    .flags
                    .get(flag)
                    .map_or_else(|| "(not set)".to_owned(), RegValue::display);
                format!("{}: {old} → {}", flag.value_name(), value.display())
            }
            Self::DeleteFlag { flag } => {
                let old = before
                    .flags
                    .get(flag)
                    .map_or_else(|| "(not set)".to_owned(), RegValue::display);
                format!("{}: {old} → (not set)", flag.value_name())
            }
            Self::DeleteRestrictionsKeyIfEmpty => "remove empty key Restrictions".into(),
        }
    }
}

/// How a policy edit ended when it did not succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionFailure {
    /// `prepare` | `plan` | `write` | `pre_save_check` | `save` | `store_verification`.
    pub stage: &'static str,
    /// What went wrong.
    pub error: String,
    /// Whether the policy store may have been changed.
    pub store_changed: bool,
    /// When the store was changed: whether restoring the state from before
    /// this operation succeeded (read back).
    pub rollback_succeeded: Option<bool>,
    /// Details of the restoring attempt.
    pub rollback_detail: Vec<String>,
}

impl TransactionFailure {
    /// A failure before anything reached the policy store.
    #[must_use]
    pub fn unchanged(stage: &'static str, error: String) -> Self {
        Self {
            stage,
            error,
            store_changed: false,
            rollback_succeeded: None,
            rollback_detail: Vec::new(),
        }
    }
}

/// A policy edit that was saved and read back from the policy store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionReport {
    /// Managed state in the store before the edit.
    pub before: RestrictionsSnapshot,
    /// Managed state read back from the store after saving, in a new session.
    pub after: RestrictionsSnapshot,
    /// Number of steps executed.
    pub ops_applied: usize,
}

/// Exactly what one apply operation changed, so that it can be undone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedChanges {
    /// The managed state before the operation.
    pub baseline: RestrictionsSnapshot,
    /// RustWard created the Restrictions key.
    pub key_created: bool,
    /// List subkeys RustWard created.
    pub lists_created: BTreeSet<ListName>,
    /// Entries RustWard wrote: list → value name → text.
    pub added_entries: BTreeMap<ListName, BTreeMap<String, String>>,
    /// Flags RustWard changed, with the value it wrote.
    pub flags_written: BTreeMap<FlagName, RegValue>,
    /// The expected managed state after the operation.
    pub result: RestrictionsSnapshot,
}

/// A computed edit: the steps and the state they must produce.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEdit {
    /// Steps, in order.
    pub ops: Vec<WriteOp>,
    /// State the steps produce (compared with the read-back).
    pub expected: RestrictionsSnapshot,
    /// Things left alone because someone else changed them.
    pub conflicts: Vec<String>,
}

/// Apply `ops` to a snapshot (what the writer will produce).
#[must_use]
pub fn simulate(before: &RestrictionsSnapshot, ops: &[WriteOp]) -> RestrictionsSnapshot {
    let mut s = before.clone();
    for op in ops {
        match op {
            WriteOp::CreateRestrictionsKey => s.key_exists = true,
            WriteOp::CreateList { list } => {
                s.lists.entry(*list).or_default().exists = true;
            }
            WriteOp::SetListEntry { list, name, text } => {
                let l = s.lists.entry(*list).or_default();
                l.exists = true;
                l.entries.insert(name.clone(), RegValue::sz(text));
            }
            WriteOp::DeleteListEntry { list, name } => {
                if let Some(l) = s.lists.get_mut(list) {
                    l.entries.remove(name);
                }
            }
            WriteOp::DeleteListIfEmpty { list } => {
                if s.lists.get(list).is_some_and(|l| l.entries.is_empty()) {
                    s.lists.remove(list);
                }
            }
            WriteOp::SetFlag { flag, value } => {
                s.flags.insert(*flag, value.clone());
            }
            WriteOp::DeleteFlag { flag } => {
                s.flags.remove(flag);
            }
            WriteOp::DeleteRestrictionsKeyIfEmpty => {
                if s.is_empty_key() {
                    s = RestrictionsSnapshot::default();
                }
            }
        }
    }
    s
}

/// Differences between an expected and an actual managed state. Empty when
/// they agree. An absent list and an empty list are the same thing here:
/// Windows does not need to create an empty list subkey.
#[must_use]
pub fn differences(expected: &RestrictionsSnapshot, actual: &RestrictionsSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for f in FlagName::ALL {
        let e = expected.flags.get(&f);
        let a = actual.flags.get(&f);
        let same = match (e, a) {
            (Some(x), Some(y)) => x.kind == y.kind && x.bytes() == y.bytes(),
            (None, None) => true,
            _ => false,
        };
        if !same {
            out.push(format!(
                "{}: expected {}, found {}",
                f.value_name(),
                e.map_or_else(|| "(not set)".to_owned(), RegValue::display),
                a.map_or_else(|| "(not set)".to_owned(), RegValue::display),
            ));
        }
    }
    for l in ListName::ALL {
        let e = expected.list(l).texts_upper();
        let a = actual.list(l).texts_upper();
        for missing in e.difference(&a) {
            out.push(format!("{}: missing {missing}", l.key_name()));
        }
        for extra in a.difference(&e) {
            out.push(format!("{}: unexpected {extra}", l.key_name()));
        }
    }
    out
}

fn next_free_name(list: &ListState, taken: &BTreeSet<String>) -> String {
    let mut n = list
        .entries
        .keys()
        .chain(taken.iter())
        .filter_map(|k| k.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    loop {
        let candidate = n.to_string();
        let clash = list
            .entries
            .keys()
            .chain(taken.iter())
            .any(|k| k.eq_ignore_ascii_case(&candidate));
        if !clash {
            return candidate;
        }
        n += 1;
    }
}

/// Plan adding `target` to the current managed state. Entries and flags
/// that are already present (whoever wrote them) are kept.
#[must_use]
pub fn plan_apply(
    current: &RestrictionsSnapshot,
    target: &PolicyTarget,
) -> (PlannedEdit, AppliedChanges) {
    let mut ops = Vec::new();
    let mut changes = AppliedChanges {
        baseline: current.clone(),
        ..AppliedChanges::default()
    };
    if target.is_empty() {
        return (
            PlannedEdit {
                ops,
                expected: current.clone(),
                conflicts: Vec::new(),
            },
            AppliedChanges {
                result: current.clone(),
                ..changes
            },
        );
    }
    if !current.key_exists {
        ops.push(WriteOp::CreateRestrictionsKey);
        changes.key_created = true;
    }
    let set_flag =
        |ops: &mut Vec<WriteOp>, changes: &mut AppliedChanges, flag: FlagName, value: RegValue| {
            let same = current
                .flags
                .get(&flag)
                .is_some_and(|v| v.kind == value.kind && v.bytes() == value.bytes());
            if !same {
                ops.push(WriteOp::SetFlag {
                    flag,
                    value: value.clone(),
                });
                changes.flags_written.insert(flag, value);
            }
        };
    for l in ListName::ALL {
        let wanted = target.entries(l);
        if wanted.is_empty() {
            continue;
        }
        let state = current.list(l);
        if !state.exists {
            ops.push(WriteOp::CreateList { list: l });
            changes.lists_created.insert(l);
        }
        let mut present = state.texts_upper();
        let mut taken = BTreeSet::new();
        for id in wanted {
            let id = id.trim();
            if id.is_empty() || !present.insert(id.to_ascii_uppercase()) {
                continue;
            }
            let name = next_free_name(&state, &taken);
            taken.insert(name.clone());
            ops.push(WriteOp::SetListEntry {
                list: l,
                name: name.clone(),
                text: id.to_owned(),
            });
            changes
                .added_entries
                .entry(l)
                .or_default()
                .insert(name, id.to_owned());
        }
        set_flag(
            &mut ops,
            &mut changes,
            l.enabling_flag(),
            RegValue::dword(1),
        );
        if let Some(retro) = l.retroactive_flag() {
            set_flag(
                &mut ops,
                &mut changes,
                retro,
                RegValue::dword(u32::from(target.retroactive(l))),
            );
        }
    }
    if target.needs_layering() {
        set_flag(
            &mut ops,
            &mut changes,
            FlagName::AllowDenyLayered,
            RegValue::dword(1),
        );
    }
    let expected = simulate(current, &ops);
    changes.result = expected.clone();
    (
        PlannedEdit {
            ops,
            expected,
            conflicts: Vec::new(),
        },
        changes,
    )
}

/// Plan undoing `changes` from the current managed state. Only what
/// RustWard wrote, and only where it is still what RustWard wrote, is
/// changed; everything else is reported as a conflict and left alone.
#[must_use]
pub fn plan_undo(current: &RestrictionsSnapshot, changes: &AppliedChanges) -> PlannedEdit {
    let mut ops = Vec::new();
    let mut conflicts = Vec::new();
    for (list, entries) in &changes.added_entries {
        let state = current.list(*list);
        for (name, text) in entries {
            match state.entries.get(name) {
                Some(v)
                    if v.as_text()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case(text.trim())) =>
                {
                    ops.push(WriteOp::DeleteListEntry {
                        list: *list,
                        name: name.clone(),
                    });
                }
                Some(v) => conflicts.push(format!(
                    "{}\\{name} now holds {} (RustWard wrote \"{text}\"); left unchanged",
                    list.key_name(),
                    v.display()
                )),
                None => {}
            }
        }
    }
    for list in &changes.lists_created {
        ops.push(WriteOp::DeleteListIfEmpty { list: *list });
    }
    for (flag, written) in &changes.flags_written {
        let now = current.flags.get(flag);
        let still_ours =
            now.is_some_and(|v| v.kind == written.kind && v.bytes() == written.bytes());
        if !still_ours {
            if now.is_some() || changes.baseline.flags.contains_key(flag) {
                conflicts.push(format!(
                    "{} was changed after RustWard wrote it (now {}); left unchanged",
                    flag.value_name(),
                    now.map_or_else(|| "(not set)".to_owned(), RegValue::display)
                ));
            }
            continue;
        }
        match changes.baseline.flags.get(flag) {
            Some(original) if original.is_restorable() => ops.push(WriteOp::SetFlag {
                flag: *flag,
                value: original.clone(),
            }),
            Some(original) => conflicts.push(format!(
                "{}: the original value ({}) cannot be restored safely; left at {}",
                flag.value_name(),
                original.display(),
                written.display()
            )),
            None => ops.push(WriteOp::DeleteFlag { flag: *flag }),
        }
    }
    if changes.key_created {
        ops.push(WriteOp::DeleteRestrictionsKeyIfEmpty);
    }
    let expected = simulate(current, &ops);
    PlannedEdit {
        ops,
        expected,
        conflicts,
    }
}

/// Plan the next apply: first undo the operation that is currently in force
/// (if any), then add the new target, in one edit. The baseline recorded for
/// the new operation is the state after the undo, i.e. the state without
/// RustWard's earlier entries.
#[must_use]
pub fn plan_reapply(
    current: &RestrictionsSnapshot,
    previous: Option<&AppliedChanges>,
    target: &PolicyTarget,
) -> (PlannedEdit, AppliedChanges) {
    let undo = previous.map(|p| plan_undo(current, p));
    let intermediate = undo
        .as_ref()
        .map_or_else(|| current.clone(), |u| u.expected.clone());
    let (apply, changes) = plan_apply(&intermediate, target);
    let mut ops = undo.as_ref().map(|u| u.ops.clone()).unwrap_or_default();
    ops.extend(apply.ops);
    let expected = simulate(current, &ops);
    (
        PlannedEdit {
            ops,
            expected,
            conflicts: undo.map(|u| u.conflicts).unwrap_or_default(),
        },
        changes,
    )
}

/// Plan restoring an exact earlier managed state (compensation after a
/// failed save). Used only with a snapshot RustWard itself captured in the
/// same operation.
#[must_use]
pub fn plan_restore_exact(
    current: &RestrictionsSnapshot,
    wanted: &RestrictionsSnapshot,
) -> PlannedEdit {
    let mut ops = Vec::new();
    let mut conflicts = Vec::new();
    if wanted.key_exists && !current.key_exists {
        ops.push(WriteOp::CreateRestrictionsKey);
    }
    for l in ListName::ALL {
        let now = current.list(l);
        let want = wanted.list(l);
        if want.exists && !now.exists {
            ops.push(WriteOp::CreateList { list: l });
        }
        for name in now.entries.keys() {
            if !want.entries.contains_key(name) {
                ops.push(WriteOp::DeleteListEntry {
                    list: l,
                    name: name.clone(),
                });
            }
        }
        for (name, v) in &want.entries {
            if now.entries.get(name) == Some(v) {
                continue;
            }
            match v.as_text() {
                Some(text) if v.kind == REG_SZ => ops.push(WriteOp::SetListEntry {
                    list: l,
                    name: name.clone(),
                    text,
                }),
                _ => conflicts.push(format!(
                    "{}\\{name}: original entry is not plain text; not restored",
                    l.key_name()
                )),
            }
        }
        if now.exists && !want.exists {
            ops.push(WriteOp::DeleteListIfEmpty { list: l });
        }
    }
    for f in FlagName::ALL {
        match (current.flags.get(&f), wanted.flags.get(&f)) {
            (Some(_), None) => ops.push(WriteOp::DeleteFlag { flag: f }),
            (now, Some(w)) if now != Some(w) => {
                if w.is_restorable() {
                    ops.push(WriteOp::SetFlag {
                        flag: f,
                        value: w.clone(),
                    });
                } else {
                    conflicts.push(format!(
                        "{}: original value cannot be restored safely",
                        f.value_name()
                    ));
                }
            }
            _ => {}
        }
    }
    if current.key_exists && !wanted.key_exists {
        ops.push(WriteOp::DeleteRestrictionsKeyIfEmpty);
    }
    let expected = simulate(current, &ops);
    PlannedEdit {
        ops,
        expected,
        conflicts,
    }
}

/// Plan removing entries that an earlier RustWard version wrote without
/// recording a baseline: the list entries whose text is in `owned`. Flags
/// are left alone because their original values are unknown.
#[must_use]
pub fn plan_legacy_cleanup(
    current: &RestrictionsSnapshot,
    owned: &BTreeMap<ListName, Vec<String>>,
) -> PlannedEdit {
    let mut ops = Vec::new();
    for (list, ids) in owned {
        let wanted: BTreeSet<String> = ids.iter().map(|s| s.trim().to_ascii_uppercase()).collect();
        let state = current.list(*list);
        for (name, v) in &state.entries {
            if v.as_text()
                .is_some_and(|t| wanted.contains(&t.trim().to_ascii_uppercase()))
            {
                ops.push(WriteOp::DeleteListEntry {
                    list: *list,
                    name: name.clone(),
                });
            }
        }
    }
    let expected = simulate(current, &ops);
    PlannedEdit {
        ops,
        expected,
        conflicts: Vec::new(),
    }
}

/// Windows edition and build on which RustWard writes this policy.
///
/// Reuses the thresholds of the existing readiness gate: Windows 10 build
/// 19041–19045 with update revision ≥ [`crate::device_install::MIN_LAYERING_UBR_19041`],
/// or Windows 11 (build ≥ 22000); Pro, Enterprise or Education.
///
/// # Errors
/// The Turkish and English reason when the system is not supported.
pub fn windows_support(os: &crate::policy_inspect::OsFacts) -> Result<(), (String, String)> {
    if !os.is_windows {
        return Err((
            "Bu sistem Windows değil; Windows ilkesi uygulanamaz.".into(),
            "This system is not Windows; no Windows policy can be applied.".into(),
        ));
    }
    let build_ok = match (os.major, os.build, os.ubr) {
        (Some(10), Some(b), Some(ubr)) if (19041..=19045).contains(&b) => {
            ubr >= crate::device_install::MIN_LAYERING_UBR_19041
        }
        (Some(10), Some(b), _) => b >= 22000,
        _ => false,
    };
    if !build_ok {
        let found = match (os.build, os.ubr) {
            (Some(b), Some(u)) => format!("{b}.{u}"),
            (Some(b), None) => b.to_string(),
            _ => "bilinmiyor / unknown".to_owned(),
        };
        return Err((
            format!(
                "Desteklenmeyen Windows derlemesi ({found}). RustWard bu ilkeyi yalnızca Windows 10 sürüm 2004 ve sonrası (derleme 19041.1151 veya üstü) ile Windows 11 üzerinde uygular; daha eski derlemelerde katmanlı değerlendirme ve izin listeleri güvenilir biçimde çalışmaz."
            ),
            format!(
                "Unsupported Windows build ({found}). RustWard applies this policy only on Windows 10 version 2004 or later (build 19041.1151 or higher) and on Windows 11; on older builds layered evaluation and allow lists do not work reliably."
            ),
        ));
    }
    // GetProductInfo codes for Pro, Enterprise and Education families.
    const SUPPORTED: &[u32] = &[
        0x30, 0x31, 0xA1, 0xA2, 0xA4, 0xA5, // Professional, N, Workstation, for Education
        0x04, 0x1B, 0x46, 0x48, 0x54, 0x7D, 0x7E, 0x81,
        0x82, // Enterprise, N, E, evaluation, LTSC
        0x79, 0x7A, // Education, N
    ];
    const HOME: &[u32] = &[0x62, 0x63, 0x64, 0x65];
    match os.product_type {
        Some(p) if SUPPORTED.contains(&p) => Ok(()),
        Some(p) if HOME.contains(&p) => Err((
            "Windows Home sürümü desteklenmez: Home sürümünde Yerel Grup İlkesi işlenmez, bu nedenle aygıt yükleme kısıtlamaları uygulanamaz. Windows Pro, Enterprise veya Education gerekir.".into(),
            "Windows Home is not supported: Home does not process Local Group Policy, so device installation restrictions cannot be applied. Windows Pro, Enterprise or Education is required.".into(),
        )),
        other => Err((
            format!(
                "Windows sürümü belirlenemedi veya desteklenmiyor (ürün türü {}). Windows Pro, Enterprise veya Education gerekir.",
                other.map_or_else(|| "bilinmiyor".to_owned(), |p| format!("0x{p:X}"))
            ),
            format!(
                "The Windows edition could not be determined or is not supported (product type {}). Windows Pro, Enterprise or Education is required.",
                other.map_or_else(|| "unknown".to_owned(), |p| format!("0x{p:X}"))
            ),
        )),
    }
}
