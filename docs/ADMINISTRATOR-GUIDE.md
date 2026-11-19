# Administrator guide

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1. Screen names are given as English / Turkish.

## 1. What RustWard does, in one paragraph

RustWard lists the USB storage devices Windows sees, decides for each one
whether your policy allows it, and helps you put that policy into Windows
Device Installation Restrictions. Windows does the blocking. RustWard then
reads Windows back and tells you what is prepared, what is applied, what is
verified, and what Windows is actually refusing right now. These are four
different things and the product never merges them.

## 2. Accounts and rights

| Action | Needs |
|---|---|
| View status, devices, events | Any signed-in RustWard user |
| Change rules, settings, prepare or verify a policy, roll back | Windows administrator (application started elevated) **and** a RustWard administrator sign-in |

RustWard explains on the *Enforcement readiness / Uygulama Hazırlığı* screen
when the application was not started elevated: policy actions are then
disabled with the reason shown next to them.

Passwords are never written to the audit trail or the logs.

## 3. Screens

| Screen | Use |
|---|---|
| Dashboard | Current lifecycle state, connected storage, what Windows is refusing now |
| Devices / Cihazlar | Every device with identity, decision, reason, confidence and access state |
| Allowed devices / İzinli cihazlar | Brand rules (allow / deny), the Windows policy plan |
| Denied devices / Engellenen cihazlar | Devices RustWard decides to deny, with or without Windows evidence |
| Event logs / Olay kayıtları | Audit trail: filter, search, export, chain verification |
| Diagnostics / Tanılama | Service, inventory, storage and timing information |
| Enforcement readiness / Uygulama Hazırlığı | Prerequisites and the administrator-guided workflow |
| Settings / Ayarlar | Language, retention, sessions, automatic application |

## 4. The lifecycle shown on the dashboard

| State | Meaning | Evidence |
|---|---|---|
| Simulation | RustWard decides; Windows holds no rule | None from Windows |
| Policy draft | Rules were changed and not yet prepared or applied | None |
| Prepared | A change is prepared and RustWard may apply it | Stored session |
| Awaiting administrator | A change is prepared; you must apply it in Windows | Stored session |
| Applied | Windows holds restriction rules that are not yet confirmed equal to the expected policy | Policy read |
| Verification pending | Policy read back equals the expected policy; no denied device is connected, so no block was observed | Policy read |
| **Verified enforced** | Policy equals the expected one **and** Windows refuses a connected denied device now | Policy read + device state |
| Verification failed | Windows differs from the expected policy, or a device the policy denies is usable | Policy read + device state |
| Rollback pending | A rollback was started, or Windows is back at the baseline but not verified | Policy read |
| Rolled back | Windows read back equals the saved baseline | Policy read |
| Unknown | The Windows policy could not be read | — |

Only *Verified enforced* is shown in green. A connected service, a saved
policy or a past denial never produce it. Every change of state is written
to the audit trail as `enforcement_state_changed`, with a flag when the
change did not come through RustWard (for example a policy edited by hand).

## 5. Applying a policy — administrator-guided (default)

RustWard changes nothing in Windows in this workflow.

1. *Devices*: check that the target device is listed with the identity you
   expect. Check that internal disks are listed as protected.
2. *Enforcement readiness* → choose the device → **Prepare session**.
   RustWard checks the effect on other devices, stores the current Windows
   policy as the baseline and records the expected values.
3. **Show checklist**. Read the proposed values and the affected devices.
   If an internal disk or an input device appears as affected, cancel.
4. Take a VM snapshot, or make sure the fallback in `ROLLBACK-GUIDE.md` is
   available.
5. Apply the checklist yourself in `gpedit.msc`, then run
   `gpupdate /target:computer /force` as administrator.
6. Reconnect the device.
7. **Verify application**. RustWard reads the policy, compares it with the
   expected values and records the device's real Windows state. The step is
   marked complete only by this read. If the values differ, the differing
   values are listed and the state is *Verification failed*.
8. Check access yourself on a dedicated test stick (section 8).

To undo: return the policy to the baseline in `gpedit.msc`, run `gpupdate`,
then **Verify rollback**.

## 6. Applying a policy — automatic application (locked in 1.1.1)

**Not available in 1.1.1.** The built-in writer is held back while security
finding S-7 is open (`SECURITY-REVIEW-V1.1.md` section 4a). The switch in
*Settings* is shown locked with this reason; a request to turn it on, and
every request to apply or roll back through RustWard, is refused with a
message that says so, and the refusal is recorded (`windows_change_refused`,
`automatic_application_enable_refused`). The *Apply to Windows* button on the
*Allowed devices* screen is disabled with the same explanation. Use section 5.

The steps below describe the route for a later version in which the finding
is resolved:

1. *Settings* → **Automatic application** → on → save. A warning explains
   what RustWard may do from then on.
2. *Allowed devices*: set brand rules. The policy plan shows the identifiers
   that will be written, the ones that already exist in Windows, and the
   identifiers left out because they match an internal disk.
3. **Apply to Windows** → confirmation dialog → **Authorize & Apply to
   Windows**.
4. RustWard writes the policy, reads it back and records
   `compound_enforcement_applied` only when the values read back equal the
   plan. Otherwise the request fails and
   `compound_enforcement_apply_unverified` is recorded.
5. Undo with **Restore Windows Policy / Rollback** (`ROLLBACK-GUIDE.md`).

Startup re-application is a second switch that depends on the first. With it
on, the service re-applies the stored policy at start if Windows differs.
Leave it off unless you need it: it acts without an administrator present.

## 7. Reading a device row

| Field | Meaning |
|---|---|
| Decision | Allow or deny, by RustWard's policy |
| Reason and rule | Which rule matched, or "no rule — default deny" |
| Identity confidence | How well the brand is supported by the device's own identifiers (`DEVICE-POLICY.md`). Never proof of authenticity. |
| Evidence | "RustWard decision" or "Windows evidence". A deny without Windows evidence is **not** a block. |
| Access | Connected / installation allowed / installation denied by Windows / driver not working for another reason / disk driver running — and always "read/write not tested" |

## 8. Checking access yourself

RustWard does not read from or write to USB devices. To check access:

1. Use a stick kept for testing, with nothing on it you need.
2. Denied device: it must not appear in File Explorer; Device Manager shows
   it with a warning and "installation prevented by policy".
3. Allowed device: create a small text file, read it back, delete it.
4. Write down what you did, on which machine (VM or physical) and when.

## 9. Audit trail

- Records device detection, decisions, administrator actions, preparation,
  application attempts, verification, rollback, service errors and refused
  requests.
- Each record is chained to the previous one by a hash. **Verify Hash Chain** on
  the *Event logs* screen reports a break.
- Records are never rewritten. A failed operation stays failed.
- Export (CSV or JSON) and retention are on the *Event logs* and *Settings*
  screens. Retention deletes old records according to the configured number
  of days; the deletion itself is recorded (`retention_applied`).
- Not recorded: passwords, session secrets, file names or contents of USB
  devices.

## 10. When something is wrong

| Symptom | Meaning | Action |
|---|---|---|
| "Service not connected" | The desktop application cannot reach the service | Check that the service `RustWardService` runs; the status shown is then *unknown*, not *safe* |
| Policy actions disabled | Not elevated, not signed in as administrator, or automatic application locked or off | The reason is shown beside the control |
| "Refused by the security gate" | The service refused to change Windows; nothing was changed | Apply by hand (section 5) |
| *Verification failed* | Windows differs from what was expected | Compare the listed values; roll back if in doubt |
| *Applied* stays, never verified | Windows holds rules RustWard did not prepare | Somebody changed policy outside RustWard; review in `gpedit.msc` |
| Startup drift reported | Stored policy and Windows differ, automatic application off | Decide by hand which one is right |
