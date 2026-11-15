# Test results — RustWard 1.1.1

**Date:** 2026-11-15. **Source:** branch `release/v1.1.x-completion`.
Automated checks ran on commit `24d5914` (the commit the release files were
built from). Later commits change documents and add a test launcher only.

Every row names where it ran: **Linux** (container, no Windows), **Windows
host** (the build machine, build only — never used for policy tests),
**VM** (Windows 10 Pro 22H2 VMware guest), **physical** (a real
workstation), or **double** (in-memory stand-in for Windows).

## Summary

| Category | Count |
|---|---|
| Passed | 18 automated gates (Linux), Windows-target check (Linux), native build and packaging (Windows host) |
| Failed | 0 |
| Skipped | 1 test (Windows-only test inside a Linux run) |
| Blocked by missing hardware | 3 items |
| Requires Windows VM | 12 items — **none executed for 1.1.1** |
| Requires physical device | 3 items |

**No part of 1.1.1 has been executed as an installed product on Windows.**
The build succeeded; the installer was inspected but not installed.

## 1. Passed

### 1.1 Automated gates — `scripts/verify-all.sh`, Linux

| Gate | Result |
|---|---|
| `cargo fmt --check` | PASS |
| `cargo clippy` default features, `-D warnings` | PASS |
| `cargo clippy` all features, `-D warnings` | PASS |
| `cargo test` workspace, all features | PASS — 423 passed, 0 failed, 0 ignored |
| `cargo test` ui-bridge, release profile | PASS — 3 passed |
| TypeScript check | PASS |
| Vitest (user interface, against a fake backend) | PASS — 108 passed |
| Production frontend build | PASS |
| Offline assets (no remote origin in the bundle) | PASS |
| Real-backend harness build | PASS |
| TypeScript check, integration tests | PASS |
| Vitest integration (user interface ↔ real service code ↔ SQLite) | PASS — 16 passed, 1 skipped (section 3) |
| Tauri shell: fmt | PASS |
| Tauri shell: clippy | PASS |
| Tauri shell: tests | PASS — 5 passed |
| `cargo deny`, workspace, Windows target | PASS |
| `cargo deny`, Tauri shell, Windows target | PASS |
| PowerShell scripts parse (not executed) | PASS |

For comparison, tag `v1.1.0` failed four of these gates (fmt, both clippy
runs, all-features tests) and the Tauri fmt gate.

### 1.2 Windows-target check — Linux, cross-compiled, **not executed**

| Step | Result |
|---|---|
| clippy for `x86_64-pc-windows-gnu`, default / all features / release | PASS |
| Link all test binaries for Windows | PASS |
| Release executables for service and inventory tool | PASS |
| Import scan | PASS — the service contains the four registry-write functions of the gated policy writer and no other privileged import; the inventory tool contains none |

This proves the Windows-only code compiles and links. It does not prove it
works.

### 1.3 Dependency advisories

| Check | Result |
|---|---|
| `npm audit --omit=dev` (shipped frontend dependencies) | 0 vulnerabilities |
| `npm audit` including development tools | 3 (1 moderate, 2 critical) in the Vitest / tinypool test toolchain; not shipped |
| `cargo deny` advisories | PASS |

### 1.4 Native build and packaging — Windows host

Build log `build-logs\20261115-183121`, commit `24d5914`, rustc 1.92.0,
MSVC 14.51, Node.js 24.17.0. Exit code 0.

| Step | Result |
|---|---|
| Frontend install and release build of the desktop application | PASS (124 s) |
| Offline asset check | PASS |
| Preview build | PASS |
| Service, inventory tool, notifier (release, with Event Log message table) | PASS (83 s) |
| MSI bundle | PASS (137 s) |
| MSI opened read-only: service entry (LocalSystem), service and notifier files, service control, Event Log source, data-folder permissions `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` | all present |
| Build machine isolation: no `RustWardService` installed on the host | confirmed by the build script |

| File | Size (bytes) | SHA-256 |
|---|---|---|
| `RustWard-v1.1.1-x64-Setup.msi` | 220,647,424 | `bf0bc432f79cfb74beb3d35dc79a03a430e7f8f2bfc68ca36e1855c1bda410f0` |
| `RustWard-v1.1.1-Portable.zip` | 5,189,568 | `9c6473f07dc4e6c083c01ab209656188799278de20a17785ea0d37dab24e831e` |
| `RustWard-v1.1.1.exe` | 4,574,208 | `07f4378f30e8960cf9bd1c41a658bf0dcfe4999fc5af7ecb18dc516313bb64c8` |

- `SHA256SUMS.txt` re-checked with `sha256sum -c` from a second environment:
  all three OK.
- Portable ZIP content checked: application, `service\` (3 executables),
  `config\` (2 templates), `docs\` (8 documents), `README-PORTABLE.txt`,
  `BUILD-INFO.txt`.
- Not signed. Not an EXE installer. Reproducibility not tested.
- Known cosmetic defect: `BUILD-INFO.txt` labels the host "Windows 10 Pro"
  with build 22631, which is Windows 11.

### 1.5 Required test topics and where they are covered (all on doubles, Linux)

| Topic | Covered by (examples) | Evidence type |
|---|---|---|
| Kingston denial | `explicitly_denied_kingston_is_a_deny_candidate`, `checklist_reproduces_the_verified_kingston_experiment` | decision and plan logic |
| SanDisk allow, known test identifiers | `no_observed_usb_stick_matches_the_sandisk_allow_rule`, catalog and policy evaluation tests | decision logic |
| TÜBİTAK allow | `tubitak_gets_no_allow_rule_until_real_identifiers_exist` | proves **absence** of a rule; the allow case is blocked (section 4) |
| Unknown-device denial | `generic_unknown_and_unidentifiable_devices_are_denied` | decision logic |
| Conflicting identity | `conflicting_kingston_vid_with_sandisk_inquiry_fails_closed`, `allowed_vendor_name_with_foreign_vid_is_conflicting_not_allowed`, `friendly_name_spoof_never_authorizes` | decision logic |
| Known limit, documented by a test | `spoofed_inquiry_vendor_is_allowed_documenting_the_known_limitation` | a device that copies an approved identity is allowed |
| Previously installed devices | `checklist_without_retroactive_warns_that_installed_device_stays_usable`, installed-device assessment tests | plan logic |
| New devices | policy evaluation and plan tests | plan logic |
| Non-storage USB peripherals | `scenario_15_input_devices_hid_never_added_to_deny_rules`, classification fixtures (keyboard, mouse, printer, hub) | classification |
| Internal system disk safety | `brand_deny_never_targets_an_internal_disk_of_the_same_vendor`, `a_disk_with_unproven_attachment_is_treated_as_internal`, `v111_startup_refuses_to_reapply_a_rule_that_now_matches_an_internal_disk` | plan logic |
| Policy verification failure | `v111_a_write_that_does_not_show_up_in_windows_is_not_recorded_as_applied`, `a_verification_failure_is_reported_not_hidden` | workflow against a double |
| Rollback failure | `v111_a_failed_rollback_is_audited_and_stays_pending` | workflow against a double |
| Service disconnection | user-interface tests: service not installed, stopped service; `a_caller_that_cannot_be_identified_is_refused_and_disconnected` | user interface and pipe logic |
| Missing administrator privileges | `v111_without_administrator_privileges_nothing_is_applied_and_the_refusal_is_audited`, `every_mutating_request_is_privileged` | real request pipeline, double identity |
| Automatic application off | `v111_nothing_is_written_while_automatic_application_is_off`, `v111_startup_only_reports_drift_while_automatic_application_is_off` | workflow against a double |
| State model | `only_a_current_denial_with_a_matching_read_back_is_verified` (exhaustive), `v111_lifecycle_never_reports_enforcement_without_a_current_windows_denial`, `v111_reading_the_dashboard_never_writes_a_lifecycle_record` | pure logic and workflow |
| Ownership on rollback | `v111_entries_an_administrator_created_by_hand_are_never_removed` | workflow against a double |

### 1.6 Timings

In-process, Linux, debug build, synthetic inventory of 1,500 devices, four
requests running concurrently (`perf_benchmarks`):

| Request | Time |
|---|---|
| Dashboard | 228 ms |
| Device list | 233 ms |
| Readiness | 104 ms |
| Observation | 61 ms |

Client limits in the product: pipe connect 5 s; long-running administrator
requests 25 s; the user interface shows an error when a limit is reached.
**Timings on Windows were not measured for 1.1.1** (section 5).

## 2. Failed

None in the executed set.

## 3. Skipped

| Test | Reason |
|---|---|
| One user-interface integration test marked Windows-only | The run was on Linux. Not a pass. |

## 4. Blocked by missing hardware

| Test | Missing |
|---|---|
| TÜBİTAK / SIR II identification and allow | A real device and its owner. No identifiers exist; none were invented |
| Seagate denial on a device | A Seagate USB device |
| SanDisk identity re-verification | A SanDisk stick that reports SanDisk identifiers; the stick used earlier reported a generic controller identity |

## 5. Requires the Windows VM — not executed for 1.1.1

The VM is powered off; its current disk state follows work by another tool
on other versions, and its snapshot tree changed. Starting from it, or
reverting it, is the owner's decision. Every policy change in the VM needs
explicit authorization and is carried out by the owner.

| # | Test |
|---|---|
| V-1 | Clean MSI install; service starts; first-run account |
| V-2 | After install: Windows policy unchanged; automatic application off |
| V-3 | Upgrade 1.1.0 → 1.1.1: data kept; automatic application off |
| V-4 | Inventory against Device Manager; keyboard, mouse, internal disk not listed as USB storage |
| V-5 | Kingston-only regression, administrator-guided: prepare → apply by hand → verify → Windows refuses the device |
| V-6 | Rollback by hand and **Verify rollback** |
| V-7 | Lifecycle state at each step of V-5 and V-6 |
| V-8 | With automatic application off, *Apply to Windows* is refused and Windows is unchanged |
| V-9 | Internal-disk safety with a second virtual SATA disk named like a denied brand |
| V-10 | Named-pipe permissions and token checks; a standard user is refused |
| V-11 | Uninstall; data folder kept; policy untouched |
| V-12 | Timings: service connection, first request, preparation, verification, enumeration, dashboard |

Also not executed: the Rust test suite natively on Windows. The launcher
`RUN-NATIVE-TESTS.cmd` refuses to run elevated, and on the build machine
every shell started from Explorer is elevated. It did not run. It belongs in
the VM.

Earlier Windows evidence, for other builds, is unchanged and still the only
evidence that blocking works: Kingston-specific denial and rollback with the
guided workflow on 2026-11-07 (`WINDOWS-VM-KINGSTON-BLOCK-2026-11-07.md`),
and the 1.0 acceptance record (`ARGON4-PHASED-HOTFIX-ACCEPTANCE.md`, not
re-verified here).

## 6. Requires a physical device or machine

| Test |
|---|
| Any run on a physical Windows 10 or 11 workstation |
| Windows 11 (the only Windows 11 machine available is the development host, which is never used for policy tests) |
| Read and write checks on a dedicated test stick, by hand |

## 7. Installer tests

| Test | Result |
|---|---|
| MSI builds | Passed (Windows host) |
| MSI content inspected read-only | Passed (Windows host) |
| Install, upgrade, repair, uninstall | **Not executed** — requires the VM (V-1, V-3, V-11) |
