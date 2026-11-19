# Device policy

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1.

## 1. Target policy and its real status

| Device category | Target | RustWard decision | Enforced by Windows in 1.1.1 |
|---|---|---|---|
| SanDisk USB storage | Allow | Allow | Nothing is needed: no rule blocks it |
| TÜBİTAK / SIR II USB storage | Allow | **Deny (identity unknown)** | No allow rule exists — see section 4 |
| Kingston USB storage | Deny | Deny | Yes, by identifier rules, once the policy is applied |
| Seagate USB storage | Deny | Deny | Rules are generated from public identifiers; **never tested on a real Seagate device** |
| Unknown USB storage | Deny | Deny | **No.** See `WINDOWS-ENFORCEMENT.md` section 4 |
| Other unapproved USB storage | Deny | Deny | Only brands with rules in the catalog |
| USB keyboard, mouse | Keep working | Not storage; never evaluated for blocking | Never targeted |
| Printers | Keep working | Not storage | Never targeted |
| Internal system disks | Keep working | Protected | Excluded from every rule (section 5) |

The most important line is "Unknown USB storage". The engine decides *deny*,
and says so, but Windows does not block a brand it has no rule for. The
product states this on the dashboard instead of claiming default-deny.

## 2. Identity is reported, not proven

Every identifier RustWard uses is text or a number that the device reports
about itself:

| Source | Example | Can be copied by another device |
|---|---|---|
| USB vendor ID / product ID | `VID_0951&PID_1666` | Yes |
| USBSTOR vendor and product text | `USBSTOR\DiskKingston…` | Yes |
| SCSI INQUIRY vendor (UASP devices) | `SCSI\Disk…SanDisk…` | Yes |
| Friendly name, manufacturer string | "Kingston DataTraveler 3.0" | Yes |

No plain USB storage device offers a cryptographic proof of its maker.
RustWard therefore never calls a device "genuine". It reports an **identity
confidence** instead:

| Confidence | Meaning |
|---|---|
| `corroborated` | Two independent sources name the same brand |
| `single_source` | One source names a brand |
| `conflicting` | Sources name different brands — treated as unknown, denied |
| `generic` | Only controller or generic text ("Generic", "USB Disk") — denied |
| `missing` | No usable identifier — denied |

An allow decision for an approved brand means "this device reports the
identifiers of an approved brand", nothing more.

## 3. How a decision is made

1. Classification: is the device USB storage at all? Keyboards, mice,
   printers, hubs and internal disks are classified first and leave the
   storage policy.
2. Identification: the sources above are matched against the manufacturer
   catalog (`config/manufacturer-catalog.json`, 52 brands).
3. Decision, in this order: explicit deny rule → explicit allow rule →
   default deny. There is no fallback to allow.
4. Explanation: every decision carries the device identity, the matching
   rule, the result, the reason, the confidence with its limits, a timestamp,
   and whether it is a RustWard decision only or backed by Windows evidence.

The engine is deterministic: the same inventory and policy always give the
same decisions. It is covered by unit tests in `rustward-core` and
integration tests in `rustward-app`.

## 4. TÜBİTAK / SIR II

The catalog entry for this category has **no identifiers**. No real device
of this type has been examined, and identifiers are not invented.
Consequences:

- A TÜBİTAK / SIR II device is evaluated as unknown and denied by RustWard's
  decision.
- No allow rule is generated for it
  (test `tubitak_gets_no_allow_rule_until_real_identifiers_exist`).
- As long as Windows blocks only listed brands, such a device works in
  practice, like any unlisted brand.

To complete this category a real device has to be connected to the test VM
and its identifiers recorded: the device before unlocking, after unlocking,
and any additional interface it exposes (keypad or unlock partition). The
PIN is never entered into, requested by or stored by RustWard.

## 5. Internal disk protection

A brand-level rule such as `SCSI\DiskKINGSTON` would also match an internal
SATA SSD of the same brand. Since 1.1.1 the policy compiler refuses to emit
any deny identifier that matches a connected disk which is not provably
USB-attached. Left-out identifiers are listed as warnings in the plan, and
the pre-apply checklist is computed from the real inventory.

Limits:

- The check uses the current inventory. A disk that is not connected when
  the plan is made is not considered.
- With an empty inventory the checklist says the check could not be made;
  startup re-application refuses to run.
- The check has been verified by automated tests only, not on a machine
  with a real internal disk of a denied brand.

## 6. Test identifiers used in automated tests

| Brand | Identifiers | Origin |
|---|---|---|
| Kingston | VID `0951`, PID `1666`, `USBSTOR\DiskKingstonDataTraveler_3.0` | Observed in the Windows 10 VM on 2026-11-07 |
| SanDisk | VID `0781`; UASP `SCSI\Disk…SanDisk…` | Catalog entry marked lab-verified by the 1.0 acceptance record; **not re-verified for 1.1.1** |
| Seagate | VID `0BC2`, `0477`, `1A2A` | Public USB ID registry only |
| "VendorC" `346D:5678` | Generic controller identity | Observed in the VM; treated as unknown, never as a trusted brand |
