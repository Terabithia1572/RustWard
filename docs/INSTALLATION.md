# Installation

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1. Offline installation; no network access is needed
at any step.

## Requirements

| Item | Requirement |
|---|---|
| Windows | Windows 10 Pro / Enterprise / Education x64 (tested: 22H2 in a VM). Windows 11 Pro: builds and is expected to work, **not tested**. Windows Home is not supported (no Local Group Policy). |
| Rights | A local administrator account for installation and for every policy action |
| Runtime | Microsoft Edge WebView2 Runtime. The MSI carries the offline installer. |
| Disk | About 500 MB including WebView2 |

## Packages

| File | Contents | Use |
|---|---|---|
| `RustWard-v1.1.1-x64-Setup.msi` | Desktop application, Windows service, notifier, Event Log source, WebView2 offline installer | Normal installation |
| `RustWard-v1.1.1-Portable.zip` | The same executables, configuration templates, documentation | Inspection, or manual deployment by an administrator |
| `RustWard-v1.1.1.exe` | The desktop application only | Not an installer |
| `SHA256SUMS.txt` | SHA-256 of the files above | Integrity check |

**There is no EXE installer.** The project's bundle configuration produces an
MSI only. `RustWard-v1.1.1.exe` is the bare application; without the service
it can show nothing and change nothing.

**The binaries and the MSI are not code-signed.** Windows SmartScreen and
some endpoint products will warn. Verify the checksum instead:

```powershell
Get-FileHash .\RustWard-v1.1.1-x64-Setup.msi -Algorithm SHA256
```

Compare the result with `SHA256SUMS.txt`.

## Install

1. Verify the checksum.
2. Run the MSI as administrator.
3. The installer:
   - copies the program to `C:\Program Files\RustWard`;
   - registers the service `RustWardService` ("RustWard USB Depolama
     Denetimi"), account LocalSystem, automatic start, restart on failure;
   - registers the Event Log source `RustWard` in the Application log;
   - creates `%ProgramData%\RustWard`, accessible to SYSTEM and
     Administrators only.
4. Start RustWard **as administrator**. On first start create the initial
   RustWard administrator account and store the recovery key somewhere safe.

Installing changes no Windows policy. After installation RustWard only
observes and verifies. Automatic application is locked in 1.1.1 and cannot
be turned on.

## Upgrade from 1.1.0

Install the 1.1.1 MSI over 1.1.0. Settings, policy and the audit trail are
kept. Two behaviours change on purpose:

- **Automatic application is off after the upgrade and locked**, even if
  1.1.0 applied policy before. Policy that is already in Windows stays there
  and keeps working; RustWard 1.1.1 does not change or remove it. To remove
  it, use the Group Policy editor (`ROLLBACK-GUIDE.md`, route 2).
- Startup re-application follows that switch. With the switch off, a
  difference between the stored policy and Windows is reported
  (`startup_policy_drift_detected`), not corrected.

## Uninstall

1. Roll back any applied policy first and verify it (`ROLLBACK-GUIDE.md`).
   **Uninstalling does not remove Windows policy.**
2. Windows Settings → Apps → RustWard → Uninstall, or
   `msiexec /x RustWard-v1.1.1-x64-Setup.msi`.
3. `%ProgramData%\RustWard` (audit database, settings, backups) is kept.
   Delete it by hand only when the audit trail is no longer needed.

## Portable package

A ZIP cannot install a Windows service. The portable package is meant for
inspection and for carrying the files to an offline machine.
`README-PORTABLE.txt` in the archive says the same. Running only the desktop
executable from the ZIP shows the "service not connected" state. Creating
the service by hand is not supported: it would skip the permissions the MSI
sets on the data folder.

## Verification status of these steps

| Step | 1.1.1 |
|---|---|
| MSI build | See `TEST-RESULTS-V1.1.md` |
| Install on a clean Windows 10 VM | See `TEST-RESULTS-V1.1.md` |
| Upgrade 1.1.0 → 1.1.1 | See `TEST-RESULTS-V1.1.md` |
| Uninstall | See `TEST-RESULTS-V1.1.md` |
| Windows 11 | Not tested |
