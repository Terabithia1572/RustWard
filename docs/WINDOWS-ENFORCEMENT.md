# Windows enforcement — what RustWard uses and what it proves

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1. Earlier analyses are kept for history:
`PHASE6-WINDOWS-ENFORCEMENT-FEASIBILITY.md`, `ENFORCEMENT-FEASIBILITY.md`,
`WINDOWS-ENFORCEMENT-OPTIONS.md`.

## 1. The mechanism

RustWard has no kernel driver. Blocking is done by Windows itself, through
**Device Installation Restrictions** (Computer Configuration → Administrative
Templates → System → Device Installation → Device Installation Restrictions).
RustWard's own part is to decide which hardware identifiers go into that
policy, to read the policy back, and to observe what Windows then does with
the connected devices.

| Windows setting | Used by RustWard 1.1.1 | Purpose |
|---|---|---|
| Prevent installation of devices that match any of these device IDs (`DenyDeviceIDs`) | Yes | One entry per identifier of a denied brand or device |
| Also apply to matching devices that are already installed (`DenyDeviceIDsRetroactive`) | Yes, when the administrator selects it | Without it, a device installed earlier keeps working |
| Allow installation of devices that match any of these device IDs (`AllowDeviceIDs`) | Only for brands with real identifiers in the catalog | Exceptions under a broader deny |
| Prevent installation of devices using drivers that match these setup classes (`DenyDeviceClasses`) | **No** | See section 4 |
| Apply layered order of evaluation (`AllowDenyLayered`) | **No** | Needed only for the class-wide design in section 4 |
| Removable Storage Access (deny read / deny write) | **No** | Class-wide; cannot distinguish brands |

## 2. What a deny entry does, and what it does not

- Windows compares each entry with **every hardware ID and compatible ID** of
  a device. An entry such as `USBSTOR\DiskKingston` matches every device whose
  identifiers start with that text.
- A match prevents the **installation** of the device's driver. The device
  appears in Device Manager with problem code 28 or 1 and no disk or volume is
  exposed. It does not appear as a drive letter.
- A device that was installed **before** the rule existed keeps working until
  it is uninstalled or the retroactive option is on.
- Policy changes take effect after a policy refresh; a device that is already
  connected usually has to be reconnected or restarted in Device Manager.
- The rule says nothing about who made the device. The identifiers are text
  the device reports about itself. A device that reports another brand's
  identifiers is treated as that brand. See `DEVICE-POLICY.md`.

**Problem code 1 or 28 is evidence that installation was refused. It is not a
tested read or write denial.** RustWard therefore reports "installation denied
by Windows" and, separately and always, "read/write not tested".

## 3. How RustWard reaches the policy

Two routes exist. Which one is active is an administrator setting.

| Route | Who changes Windows | When |
|---|---|---|
| **Administrator-guided** (default) | The administrator, in `gpedit.msc`, following the checklist RustWard prepares | Always available. RustWard prepares, then verifies by reading Windows. It changes nothing. |
| **Automatic application** | RustWard's service, through the Local Group Policy interface (`IGroupPolicyObject`) | **Locked in 1.1.1** while security finding S-7 is open: it cannot be turned on, and the service refuses every such request. |

While automatic application is off, every code path that could write policy,
restart a device or roll back receives a backend that refuses. This is tested
(`v111_nothing_is_written_while_automatic_application_is_off`).

Open issue with the automatic route (finding S-7 in
`SECURITY-REVIEW-V1.1.md`): after saving through the Group Policy interface
the writer also writes the same values directly under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`. That
second write is outside the supported interface. It is one of the reasons the
automatic route stays off by default.

## 4. Default-deny for unknown USB storage — feasibility

The target policy is "deny every USB storage device except approved brands".
With identifier lists alone this cannot be expressed: a deny list names what
is denied; an unknown brand is by definition not on it.

| Design | Result |
|---|---|
| Deny list per brand (what 1.1.1 does) | Blocks the brands on the list. **An unknown brand is not blocked.** |
| Deny setup class `DiskDrive` + layered evaluation + allow entries for approved brands | The only built-in way to deny unknown brands. The class also contains **internal disks**. Without correct allow entries for the system disk and its controller, and with the retroactive option, the machine can become unbootable. Not implemented; must be proven in a VM first. |
| Removable Storage Access: deny all | Blocks every removable disk including approved brands. No per-brand exceptions. |
| Microsoft Defender device control | Per-device rules, but needs Defender for Endpoint licensing and management. Not available offline on Pro. |

**Status in 1.1.1:** RustWard evaluates unknown devices as *deny* and shows
this decision, but the decision for an unknown brand is **not enforced by
Windows**. The dashboard and the device list label it as a RustWard decision
without Windows evidence. Closing this gap needs the class-wide design, which
is blocked until a Kingston-only regression and its rollback have been
re-verified in the VM (`TEST-RESULTS-V1.1.md`).

## 5. Existing and new devices, precedence

| Case | Behaviour |
|---|---|
| New device, matching deny entry | Installation refused (code 28) |
| Installed earlier, deny entry added, retroactive off | Keeps working |
| Installed earlier, deny entry added, retroactive on | Windows removes the installation at the next policy refresh / reconnect |
| Matching allow entry and matching deny entry, layering off | **Deny wins** |
| Layering on | Instance ID rules > device ID rules > setup class rules > removable-device rule |
| Deny entry removed | The device must be reconnected or rescanned to be installed again |

## 6. Windows versions

Device Installation Restrictions exist on Windows 10 and 11 Pro, Enterprise
and Education. Home has no Local Group Policy processing. Layered evaluation
needs Windows 10 1809 or later with current updates.

| Platform | Evidence |
|---|---|
| Windows 10 Pro 22H2 (VMware guest) | Kingston-specific denial and rollback observed on 2026-11-07 with the guided workflow (`WINDOWS-VM-KINGSTON-BLOCK-2026-11-07.md`). Later 1.0/1.1 results are reported in `ARGON4-PHASED-HOTFIX-ACCEPTANCE.md` and were not repeated for 1.1.1. |
| Windows 11 Pro | **Not tested.** The development host is Windows 11 and is deliberately never used for policy tests. |
| Physical workstation | **Not tested.** |

## 7. What RustWard counts as proof

| Statement in the product | Required evidence |
|---|---|
| Policy prepared | A stored session with the expected values. No Windows evidence. |
| Policy applied | Windows contains restriction rules, read by RustWard. |
| Policy verified | The values read back equal the expected policy. |
| **Verified enforced** | Policy verified **and** a connected device that the policy denies is refused by Windows right now. |
| Rolled back | Windows read back equal to the saved baseline. |

A policy that is applied and read back while no denied device is connected is
shown as "policy applied and verified — no actual block observed yet". It is
not shown as protection.
