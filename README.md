# RustWard

**Offline USB storage access control for Windows 10/11 Pro, built on Windows
Device Installation Restrictions.**

[Türkçe](README_TR.md) · Developer: **Yunus İNAN**

> **Status — version 1.1.1 (November 2026): release candidate, not
> production-certified.**
>
> - RustWard blocks USB storage of **listed brands** through Windows policy.
>   **Unknown brands are not blocked by Windows**; RustWard only reports its
>   own deny decision for them.
> - Windows evidence exists from one Windows 10 Pro 22H2 virtual machine and
>   for earlier builds. What has and has not been run for 1.1.1 is listed in
>   [docs/TEST-RESULTS-V1.1.md](docs/TEST-RESULTS-V1.1.md).
> - RustWard 1.1.1 changes nothing in Windows. An administrator applies the
>   policy by hand in the Group Policy editor; RustWard verifies the result by
>   reading Windows. **1.1.2-test:** RustWard can also apply and roll back the policy itself, from the policy plan, with an elevated administrator's confirmation — see [docs/V1.1.2-TEST-BUILD.md](docs/V1.1.2-TEST-BUILD.md). Not yet runtime-verified on Windows.
> - Device identity is self-reported by the device and is never proof of
>   authenticity.
> - Binaries are **not code-signed**.

## What it does

| | |
|---|---|
| Inventory | Lists USB storage (USBSTOR and UASP/SCSI), other USB devices and internal disks from Windows itself, with identifiers, parent, driver state and problem code |
| Policy | Brand rules (allow / deny) with default deny. Every decision is explained: identity, rule, reason, confidence, and whether Windows evidence backs it |
| Enforcement | Compiles deny rules into Device Installation Restrictions. Windows does the blocking |
| Verification | Reads the policy back and observes what Windows does with connected devices. Prepared, applied, verified and enforced are separate states |
| Rollback | Removes only its own entries; verified by reading Windows |
| Audit | Append-only, hash-chained local audit trail with filter, search, export and retention; mirrored to the Windows Event Log |
| Languages | Turkish and English |

## Target policy and real status

| Device category | Target | Status in 1.1.1 |
|---|---|---|
| Kingston USB storage | Deny | Blocked by Windows once the policy is applied (observed in the VM with earlier builds) |
| Seagate USB storage | Deny | Rules from public identifiers; never tested on a device |
| SanDisk USB storage | Allow | Works: no rule blocks it |
| TÜBİTAK / SIR II | Allow | No identifiers known; treated as unknown |
| Unknown / other USB storage | Deny | **RustWard decision only — not blocked by Windows** |
| Keyboards, mice, printers | Keep working | Never targeted |
| Internal disks | Keep working | Excluded from every rule |

Details: [docs/DEVICE-POLICY.md](docs/DEVICE-POLICY.md),
[docs/WINDOWS-ENFORCEMENT.md](docs/WINDOWS-ENFORCEMENT.md).

## Two ways to apply a policy

| Route | Who changes Windows | Default |
|---|---|---|
| Administrator-guided | The administrator in `gpedit.msc`, from the checklist RustWard prepares; RustWard then verifies | Yes |
| Automatic application | RustWard's service, on an administrator's command | **Locked in 1.1.1.** It cannot be turned on while security finding S-7 is open; see [docs/SECURITY-REVIEW-V1.1.md](docs/SECURITY-REVIEW-V1.1.md) |

## Architecture

```text
Desktop application (Tauri 2, React, TypeScript) — one validated command
  ├─► \\.\pipe\RustWard.Status.v1   read-only
  └─► \\.\pipe\RustWard.Admin.v1    elevated administrators only
        └─► rustward-service.exe (Windows service)
              rustward-app          requests, sessions, workflow, lifecycle
              rustward-core         classification, identification, policy
              rustward-enforcement  policy plan, observer, state model
              rustward-windows      SetupAPI, policy reader/writer, Event Log
              rustward-ipc          typed requests, authorization, pipes
              rustward-storage      SQLite, audit chain
```

More: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Install

1. Verify the SHA-256 value of `RustWard-v1.1.1-x64-Setup.msi` against
   `SHA256SUMS.txt`.
2. Run the MSI as administrator.
3. Start RustWard as administrator and create the first RustWard
   administrator account.

There is no EXE installer. The portable ZIP is for inspection and offline
transfer; it cannot install the service. Full instructions, upgrade and
uninstall: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Build

Windows x64 with Rust (MSVC), Visual Studio C++ Build Tools, Windows SDK,
Node.js 22 and WebView2:

```cmd
BUILD-RUSTWARD.cmd
```

## Test

```sh
scripts/verify-all.sh          # every check that does not need Windows
```

```powershell
cargo test --workspace
npm --prefix apps/rustward-desktop test -- --run
```

Results, split into passed, failed, skipped and blocked:
[docs/TEST-RESULTS-V1.1.md](docs/TEST-RESULTS-V1.1.md).

## Documentation

| Document | Content |
|---|---|
| [INSTALLATION](docs/INSTALLATION.md) | Install, upgrade, uninstall, packages |
| [ADMINISTRATOR-GUIDE](docs/ADMINISTRATOR-GUIDE.md) | Screens, states, both workflows, audit |
| [DEVICE-POLICY](docs/DEVICE-POLICY.md) | Policy, identity and its limits |
| [WINDOWS-ENFORCEMENT](docs/WINDOWS-ENFORCEMENT.md) | The Windows mechanism and what counts as proof |
| [ROLLBACK-GUIDE](docs/ROLLBACK-GUIDE.md) | Three rollback routes |
| [SECURITY-REVIEW-V1.1](docs/SECURITY-REVIEW-V1.1.md) | Findings and the verdict on automatic application |
| [KNOWN-LIMITATIONS](docs/KNOWN-LIMITATIONS.md) | What does not work or is not verified |
| [TEST-RESULTS-V1.1](docs/TEST-RESULTS-V1.1.md) | Test evidence |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Components, types, state model |
| [RELEASE-CHECKLIST](docs/RELEASE-CHECKLIST.md) | Steps before a tag |
| [V1.1-COMPLETION-AUDIT](docs/V1.1-COMPLETION-AUDIT.md) · [V1.1-COMPLETION-REPORT](docs/V1.1-COMPLETION-REPORT.md) | State found, work done, what remains |

Older documents in `docs/` (phase and acceptance records) are kept as
history and describe earlier versions.

## Versions

| Tag | State |
|---|---|
| `v1.0.0` | First release. Unchanged and recoverable. |
| `v1.1.0` | Sign-in, audit and notification features. Contains the safety defects listed in the security review. |
| 1.1.1 | This branch. Not tagged until the release checklist is complete. |
