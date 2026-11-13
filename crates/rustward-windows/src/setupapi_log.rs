//! Read-only parser for `%SystemRoot%\INF\setupapi.dev.log`.
//!
//! Correlates Windows Device Installation policy denial events (`0xE0000248` /
//! "The installation of this device is forbidden by system policy") against
//! specific PnP instance IDs so RustWard never treats generic `CM_PROB_*` codes
//! or stale logs as verified OS policy enforcement.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Maximum bytes read from the tail of `setupapi.dev.log` to stay sub-10ms.
const MAX_TAIL_BYTES: u64 = 2 * 1024 * 1024;

/// A single device installation section parsed from `setupapi.dev.log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupApiSectionOutcome {
    /// Upper-cased PnP device instance ID extracted from `>>>  [Device Install ... - <InstanceId>]`.
    pub instance_id: String,
    /// Raw header text inside brackets.
    pub section_header: String,
    /// `>>>  Section start YYYY/MM/DD HH:MM:SS.fff` timestamp string if present.
    pub section_start: Option<String>,
    /// True when this section failed specifically with `0xE0000248` policy prohibition.
    pub policy_forbidden: bool,
    /// True when this section exited with `SUCCESS`.
    pub succeeded: bool,
    /// Matching error summary line (`Error 0xe0000248: ...` or `Exit status: ...`).
    pub error_detail: Option<String>,
}

/// Summary extracted from `setupapi.dev.log` (or an empty unavailable marker on error).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupApiLogSummary {
    /// True when `setupapi.dev.log` was readable on this host.
    pub log_readable: bool,
    /// Latest section outcomes keyed chronologically (most recent entry per instance last).
    pub sections: Vec<SetupApiSectionOutcome>,
}

impl SetupApiLogSummary {
    /// Returns the most recent section recorded for `instance_id` (case-insensitive),
    /// preferring exact match, or parent/sibling check provided by callers.
    #[must_use]
    pub fn latest_for_instance(&self, instance_id: &str) -> Option<&SetupApiSectionOutcome> {
        let needle = instance_id.trim();
        self.sections
            .iter()
            .rev()
            .find(|s| s.instance_id.eq_ignore_ascii_case(needle))
    }

    /// True if the *most recent* SetupAPI install section for `instance_id` specifically
    /// terminated with `0xE0000248` system policy prohibition (not superseded by a later SUCCESS).
    #[must_use]
    pub fn has_active_policy_denial(&self, instance_id: &str) -> Option<&SetupApiSectionOutcome> {
        let latest = self.latest_for_instance(instance_id)?;
        if latest.policy_forbidden && !latest.succeeded {
            Some(latest)
        } else {
            None
        }
    }
}

/// Default Windows location `%SystemRoot%\INF\setupapi.dev.log`.
#[must_use]
pub fn default_setupapi_log_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("INF").join("setupapi.dev.log")
}

/// Read and parse the tail of `%SystemRoot%\INF\setupapi.dev.log` cleanly.
#[must_use]
pub fn read_default_setupapi_log() -> SetupApiLogSummary {
    read_setupapi_log_from_path(&default_setupapi_log_path())
}

/// Read and parse the tail of `path`. Returns `log_readable: false` when inaccessible.
#[must_use]
pub fn read_setupapi_log_from_path(path: &Path) -> SetupApiLogSummary {
    let Ok(mut file) = File::open(path) else {
        return SetupApiLogSummary::default();
    };
    let Ok(meta) = file.metadata() else {
        return SetupApiLogSummary::default();
    };
    let len = meta.len();
    let mut skipped_partial_first_line = false;
    if len > MAX_TAIL_BYTES {
        if file.seek(SeekFrom::Start(len - MAX_TAIL_BYTES)).is_err() {
            return SetupApiLogSummary::default();
        }
        skipped_partial_first_line = true;
    }
    let mut buf = Vec::with_capacity(usize::try_from(len.min(MAX_TAIL_BYTES)).unwrap_or(65536));
    if file.read_to_end(&mut buf).is_err() {
        return SetupApiLogSummary::default();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if skipped_partial_first_line && let Some(pos) = text.find('\n') {
        text = text[pos + 1..].to_owned();
    }
    parse_setupapi_log_text(&text)
}

/// Parse text slices of `setupapi.dev.log` (read-only pure function).
#[must_use]
pub fn parse_setupapi_log_text(text: &str) -> SetupApiLogSummary {
    let mut summary = SetupApiLogSummary {
        log_readable: true,
        sections: Vec::new(),
    };

    let mut cur_header: Option<String> = None;
    let mut cur_instance: Option<String> = None;
    let mut cur_start: Option<String> = None;
    let mut cur_forbidden = false;
    let mut cur_succeeded = false;
    let mut cur_detail: Option<String> = None;

    let flush = |summary: &mut SetupApiLogSummary,
                 header: &mut Option<String>,
                 inst: &mut Option<String>,
                 start: &mut Option<String>,
                 forbidden: &mut bool,
                 succeeded: &mut bool,
                 detail: &mut Option<String>| {
        if let (Some(hdr), Some(id)) = (header.take(), inst.take())
            && !id.is_empty()
            && (*forbidden || *succeeded || detail.is_some())
        {
            summary.sections.push(SetupApiSectionOutcome {
                instance_id: id,
                section_header: hdr,
                section_start: start.take(),
                policy_forbidden: *forbidden,
                succeeded: *succeeded,
                error_detail: detail.take(),
            });
        }
        *header = None;
        *inst = None;
        *start = None;
        *forbidden = false;
        *succeeded = false;
        *detail = None;
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with(">>>  [") && line.ends_with(']') {
            flush(
                &mut summary,
                &mut cur_header,
                &mut cur_instance,
                &mut cur_start,
                &mut cur_forbidden,
                &mut cur_succeeded,
                &mut cur_detail,
            );
            let inner = line
                .strip_prefix(">>>  [")
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or("")
                .trim();
            if let Some(inst) = extract_instance_from_header(inner) {
                cur_header = Some(inner.to_owned());
                cur_instance = Some(inst);
            }
            continue;
        }
        if cur_header.is_none() {
            continue;
        }
        if let Some(ts) = line.strip_prefix(">>>  Section start") {
            cur_start = Some(ts.trim().to_owned());
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("0xe0000248") || lower.contains("forbidden by system policy") {
            cur_forbidden = true;
            cur_detail = Some(line.to_owned());
            continue;
        }
        if line.starts_with("<<<  [Exit status:") {
            if lower.contains("success") {
                cur_succeeded = true;
            }
            if cur_detail.is_none() && (cur_forbidden || lower.contains("failure")) {
                cur_detail = Some(line.to_owned());
            }
            flush(
                &mut summary,
                &mut cur_header,
                &mut cur_instance,
                &mut cur_start,
                &mut cur_forbidden,
                &mut cur_succeeded,
                &mut cur_detail,
            );
        }
    }

    flush(
        &mut summary,
        &mut cur_header,
        &mut cur_instance,
        &mut cur_start,
        &mut cur_forbidden,
        &mut cur_succeeded,
        &mut cur_detail,
    );

    summary
}

fn extract_instance_from_header(header: &str) -> Option<String> {
    // Common headers:
    // "Device Install (Hardware initiated) - USB\VID_0781&PID_55A3\..."
    // "Device Install (DiInstallDevice) - SCSI\DISK&VEN_USB&PROD_SANDISK_3.2GEN1\..."
    let (_, rhs) = header.rsplit_once(" - ")?;
    let trimmed = rhs.trim();
    if trimmed.contains('\\') {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_denial_and_subsequent_recovery_chronologically() {
        let log = r#"
>>>  [Device Install (Hardware initiated) - SCSI\DISK&VEN_USB&PROD_SANDISK_3.2GEN1\7&1234&0&000000]
>>>  Section start 2026/11/13 10:00:00.100
!!!  dvi: Selecting best match - Installation was prevented by policy
!!!  dvi: Error 0xe0000248: The installation of this device is forbidden by system policy.
<<<  Section end 2026/11/13 10:00:00.250
<<<  [Exit status: FAILURE(0xe0000248)]

>>>  [Device Install (Hardware initiated) - USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\112233&0]
>>>  Section start 2026/11/13 10:01:00.000
!!!  dvi: Error 0xe0000248: The installation of this device is forbidden by system policy.
<<<  [Exit status: FAILURE(0xe0000248)]

>>>  [Device Install (DiInstallDevice) - SCSI\DISK&VEN_USB&PROD_SANDISK_3.2GEN1\7&1234&0&000000]
>>>  Section start 2026/11/13 10:05:00.000
<<<  Section end 2026/11/13 10:05:00.500
<<<  [Exit status: SUCCESS]
"#;
        let parsed = parse_setupapi_log_text(log);
        assert!(parsed.log_readable);
        // Kingston's latest section is FAILURE(0xe0000248) -> active denial confirmed!
        let k = parsed.has_active_policy_denial(
            "USBSTOR\\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\\112233&0",
        );
        assert!(k.is_some());
        assert!(k.unwrap().policy_forbidden);

        // SanDisk had an old 0xE0000248 followed by SUCCESS -> NOT currently active denial!
        let s = parsed.has_active_policy_denial(
            "SCSI\\DISK&VEN_USB&PROD_SANDISK_3.2GEN1\\7&1234&0&000000",
        );
        assert!(s.is_none());
    }
}
