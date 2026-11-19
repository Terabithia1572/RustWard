# Known limitations

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1. The list for earlier versions is in Git history
(`git show v1.1.0:docs/KNOWN-LIMITATIONS.md`).

## Protection

| ID | Limitation | Consequence |
|---|---|---|
| K-01 | **Unknown brands are not blocked by Windows.** RustWard blocks through identifier lists; an unlisted brand has no rule. | The target "deny unknown USB storage" is a RustWard decision only. The product says so. Closing it needs a class-wide Windows policy that can affect internal disks and has not been implemented or tested (`WINDOWS-ENFORCEMENT.md` §4). |
| K-02 | Device identity is self-reported. | A device that reports an approved brand's identifiers is treated as that brand. No software fix exists for plain USB storage. |
| K-03 | TÜBİTAK / SIR II has no identifiers in the catalog. | Such devices are evaluated as unknown. No allow rule exists. Needs a real device. |
| K-04 | Seagate rules come from public identifier lists only. | Never tested on a Seagate device. |
| K-05 | Blocking is at installation level. | "Installation denied by Windows" is observed. Read and write denial is **never tested by RustWard**; it follows from no disk being exposed, and must be checked by hand on a test stick. |
| K-06 | A device installed before a rule exists keeps working unless the retroactive option is used. | The plan shows whether the option is on. |
| K-07 | USB CD/DVD, MTP/PTP phones and cameras, and network storage are out of scope. | Not blocked. |
| K-08 | A local administrator can change Windows policy outside RustWard. | RustWard records the difference; it cannot prevent it. |
| K-09 | The internal-disk check uses the current inventory. | A disk connected later is not considered until the plan is recomputed. |

## Verification status

| ID | Limitation |
|---|---|
| K-10 | **1.1.1 has not been run on Windows unless `TEST-RESULTS-V1.1.md` says otherwise.** The safety fixes are proven by automated tests against test doubles. |
| K-11 | Windows 11 is untested. Physical workstations are untested. All Windows evidence in this project comes from one Windows 10 Pro 22H2 VMware guest. |
| K-12 | No automated test proves that a device is blocked. Only manual VM runs do. |
| K-13 | Timings on Windows were not measured for 1.1.1. |

## Automatic application

| ID | Limitation |
|---|---|
| K-14 | 1.1.2-test: applied and rolled back only through the confirmed policy operation; unattended (automatic) application is not offered. Not runtime-verified on Windows. |
| K-15 | S-7 (direct registry write beside the Group Policy interface) is removed from the code in 1.1.2-test; the replacement is not yet runtime-verified on Windows. |
| K-16 | Requires the service to run as LocalSystem. |

## Product and packaging

| ID | Limitation |
|---|---|
| K-17 | Binaries and MSI are not code-signed. No tamper protection. |
| K-18 | No EXE installer. MSI only. The portable ZIP cannot install the service. |
| K-19 | Uninstalling does not remove applied Windows policy. |
| K-20 | Reproducible builds (same source, same bytes) are not verified. |
| K-21 | Building the MSI needs internet on the build machine once (WebView2 offline installer, WiX). The installed product needs none. |
| K-22 | No update mechanism. |
| K-23 | The application must be started elevated for administrator actions; there is no in-app elevation (UAC) prompt and no elevation helper. |
| K-24 | Documentation is in English; the README and an administrator summary exist in Turkish. The user interface is complete in both languages. |
| K-25 | The audit trail is tamper-evident, not tamper-proof against an administrator. |
| K-26 | Windows 10 is out of mainstream support since October 2025. |

## Repository

| ID | Limitation |
|---|---|
| K-27 | Three lines of development exist (1.1.x here, an unfinished 1.2.x in another working copy, and an older observation-only branch). `main` on GitHub is behind the release tags. |
| K-28 | The public Git history contains a development machine name and local folder paths in old revisions. Not removable without rewriting history. |
