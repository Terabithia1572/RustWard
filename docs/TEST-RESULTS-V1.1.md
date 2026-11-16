# Test results — RustWard 1.1.1

**Date:** 2026-11-16 (first issued 2026-11-15). **Source:** branch `release/v1.1.x-completion`.
The release files were built from commit `e131993` (section 1.4). The
automated checks were run on that commit: 18 of 18 gates. The Windows-target
check ran on `24d5914`, whose Rust and application sources are identical
(same tree hashes).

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

**Release source commit: `e131993b0d06096590a312b65efa9e6e0d5c920b`**, source
tree clean (recorded by the build). Build log `build-logs\20261116-220655`,
rustc 1.92.0, MSVC 14.51, Node.js 24.17.0, build host Windows 11 Pro 23H2.
Exit code 0. Every step passed: frontend install, release build, offline
asset check, preview build, service / inventory / notifier build, MSI
bundle.

| File | Size (bytes) | SHA-256 | Source commit |
|---|---|---|---|
| `RustWard-v1.1.1-x64-Setup.msi` | 220,647,424 | `3b044c3af2605735655a22cdcfab352a84c98ef617c90d9da75d6541042c7f60` | `e131993` |
| `RustWard-v1.1.1-Portable.zip` | 5,189,661 | `accc5a487498def1e01ef4b7d2f5d32f0d7d552c46b585112f76e8be59b61385` | `e131993` |
| `RustWard-v1.1.1.exe` | 4,574,208 | `eca40d5a88ab9c9a0a214f266b66c35238326f0066dbea9c08c9c2d6563d0941` | `e131993` |

Verification of the packaged files, from a second environment (Linux):

| Check | Result |
|---|---|
| `sha256sum -c SHA256SUMS.txt` | 3 of 3 OK |
| `BUILD-INFO.txt`: commit `e131993`, source tree `clean`, no local folder path | Confirmed (also for the copy inside the ZIP) |
| Portable ZIP unpacked: 17 files | Each one compared: 4 executables and the launcher equal the build outputs byte for byte; 11 documents and templates equal the files at commit `e131993`; `BUILD-INFO.txt` is the same record, written before the MSI lines were added |
| ZIP entry names | Forward slashes; unpacks without warnings |
| MSI unpacked with `msiextract` | `rustward-service.exe` `5314957fe6f6…f62ce` and `rustward-notifier.exe` `773edf8d7185…b2bb` equal the build outputs byte for byte |
| Application inside the MSI (`rustward-desktop.exe`, `3a2befe8b441…f8da`) against the standalone `RustWard-v1.1.1.exe` | Same size; **27 bytes differ**, in four places: the link timestamp (twice), the debug identifier, and Tauri's bundle-type marker (`UNK` in the standalone file, `MSI` in the installed one). The installer builds the application a second time from the same commit. No code or data difference |
| MSI tables | Product version 1.1.1, per-machine; service `RustWardService`, LocalSystem, automatic start; data-folder permissions `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`; upgrade from lower versions allowed, downgrade refused |
| Commit embedded in `rustward-service.exe` | `e131993…` present; the previous build's commit absent |

Reproducibility, as far as two builds a day apart show it:
`rustward-notifier.exe` and `rustward-inventory.exe` came out byte-identical.
The service and the application differ, by design, in the embedded commit
and time. Full reproducibility is not claimed.

**Superseded build.** A first build from commit `24d5914` (2026-11-15) is
kept in `dist\v1.1.1-superseded-24d5914\` and is **not** a release
candidate. Its program sources were identical to `e131993` (same tree
hashes for `crates`, `apps`, `packaging`, `config`, `Cargo.lock`), but it
carried the older commit in its label, its `BUILD-INFO.txt` contained the
build machine's folder path, and its ZIP used backslash entry names. Its
checksums (`bf0bc432…`, `9c6473f0…`, `07f4378f…`) must not be used.

Not signed. Not an EXE installer.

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

## 4a. Windows validation matrix — status on 2026-11-16

Files under test: build `e131993`. **No test in this matrix has been run.**

| Test | Status | Reason / next step |
|---|---|---|
| Fresh installation | NOT RUN | The VM is running under another session and is not a clean machine; a clean machine needs a clone or an approved revert (`VM-VALIDATION-PLAN-1.1.1.md` §3) |
| Upgrade from the previous version | NOT RUN | Same; needs 1.1.0 installed on a clean machine first |
| Application startup and shutdown | NOT RUN | Same |
| Kingston deny regression | NOT RUN | Needs the owner's authorization and the owner to apply the policy by hand |
| Allowed-device behaviour, verified SanDisk hardware | BLOCKED | No SanDisk stick with verified identifiers |
| TÜBİTAK / SIR II | BLOCKED | No device and no identifiers |
| Rollback and restoration | NOT RUN | Follows the Kingston regression |
| Internal disk protection | NOT RUN | On Windows. (Automated tests against doubles pass; that is not this test.) |
| USB keyboard and mouse compatibility | NOT RUN | Needs USB input devices passed through to the guest during the regression |
| USB printer compatibility | BLOCKED | No USB printer available to the test |
| Read/write access verification | NOT RUN | By hand, on a dedicated test stick, after the regression and after rollback |
| Dashboard evidence and lifecycle accuracy | NOT RUN | On Windows. (Automated tests pass; not this test.) |

## 5. Requires the Windows VM — not executed for 1.1.1

On 2026-11-16 the VM was found running, with a snapshot ("Snapshot 15")
taken minutes earlier by another session; its state follows work on other
versions. See `VM-VALIDATION-PLAN-1.1.1.md`. Starting from it, or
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
