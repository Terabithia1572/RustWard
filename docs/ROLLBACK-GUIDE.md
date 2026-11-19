# Rollback guide

> **1.1.2-test:** RustWard can now apply and roll back this policy itself from the policy plan, through a confirmed, transactional Group Policy operation. Statements below that the writer is locked or that policy must be applied in `gpedit.msc` describe 1.1.1. See `V1.1.2-TEST-BUILD.md`.

Applies to RustWard 1.1.1. Keep a printed copy next to any machine on which
a policy is applied: when a rollback is needed, the machine may be hard to
use.

## Before applying anything

1. In a VM: take a snapshot and write down its name.
2. On a physical machine: have a second way in that does not depend on USB
   storage (local administrator password, recovery media already tested).
3. Check that the internal disks appear as protected in the plan and in the
   pre-apply checklist. If the checklist says the check could not be made,
   stop.
4. Save the baseline: RustWard stores the policy it read before the change
   with the session. Without a stored baseline RustWard cannot verify a
   rollback and says so.

## Route 1 — Roll back in RustWard (automatic application on)

**Not available in 1.1.1:** automatic application is locked while security
finding S-7 is open, and the *Restore Windows Policy / Rollback* button is
refused with that explanation. Use route 2. The steps below apply to a later
version.

1. Sign in as an administrator.
2. *Allowed devices* → the policy plan → **Restore Windows Policy / Rollback**.
3. RustWard removes only the entries it applied. Entries created by hand or
   by another product stay.
4. RustWard reads Windows again:
   - no RustWard entry left → recorded as `compound_enforcement_rollback_verified`;
   - entries still present → recorded as a mismatch, **not** as a verified
     rollback; continue with route 2;
   - the write failed → recorded as `compound_enforcement_rollback_failed`;
     continue with route 2.
5. Reconnect the device, or use *Recover device*. If Windows cannot restart
   the device RustWard says so and asks for a reconnect. It never removes a
   device silently.

## Route 2 — Roll back by hand (always available)

This is the route for the administrator-guided workflow, and the fallback
when RustWard or its service does not start.

1. Run `gpedit.msc` as administrator.
2. Computer Configuration → Administrative Templates → System → Device
   Installation → Device Installation Restrictions.
3. Open **Prevent installation of devices that match any of these device
   IDs**. Either remove only RustWard's entries from the list, or set the
   policy to **Not configured** if all entries are RustWard's.
4. If nothing else needs it, set **Allow installation of devices that match
   any of these device IDs** back to its previous state as well.
5. Run `gpupdate /target:computer /force` in an administrator prompt.
6. Reconnect the device, or Device Manager → Action → **Scan for hardware
   changes**.
7. In RustWard: *Enforcement readiness* → **Verify rollback**. RustWard reads
   Windows and compares it with the saved baseline. Only this read marks the
   rollback as verified. Clicking the button does not.

## Route 3 — The machine is not usable

| Situation | Action |
|---|---|
| VM | Revert to the snapshot taken before the test |
| Physical machine, Windows starts | Route 2 from an administrator account, using a PS/2 or built-in keyboard if USB input is affected (RustWard never targets input devices; this is a precaution) |
| Physical machine, Windows does not start | Windows Recovery Environment → System Restore to a restore point from before the change. Not tested by this project. |

RustWard 1.1.1 never emits a rule that matches a connected internal disk and
does not re-apply a policy at startup unless an administrator enabled both
automatic application and startup re-application. A stored rule that now
matches a non-USB disk makes startup re-application refuse and record
`startup_reconcile_refused`.

## Verifying a rollback independently of RustWard

1. `gpresult /scope computer /h report.html` — the Device Installation
   Restrictions section lists no RustWard entry.
2. Device Manager — the device has no warning sign; its status is "This
   device is working properly".
3. The drive appears in File Explorer.

Step 3 on a dedicated test stick is the only one of these that shows access.
Do not use a stick with data you need.

## Uninstalling RustWard

Uninstalling the MSI removes the program and the service. **It does not
remove a Windows policy that was applied.** Roll back first (route 1 or 2),
verify, then uninstall. The audit database in `%ProgramData%\RustWard` is
kept on uninstall.

## What has been verified

| Item | Status |
|---|---|
| Rollback of a Kingston-only rule by hand, Windows 10 VM, 2026-11-07 | Observed (`WINDOWS-VM-KINGSTON-BLOCK-2026-11-07.md`) |
| Route 1 on 1.1.1 | Automated tests against a test double only. **Not run on Windows.** |
| Route 2 with 1.1.1's verify step | **Not run on Windows.** |
| Route 3, System Restore | Not tested |
