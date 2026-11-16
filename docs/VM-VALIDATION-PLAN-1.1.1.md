# Windows VM validation plan — RustWard 1.1.1

Status: **plan. No step in it has been executed.** Written 2026-11-16 after
a read-only look at the VM in VMware Workstation. Nothing in the VM was
clicked, typed, installed, reverted or changed.

## 1. What was found

| Item | Observation (2026-11-16, about 22:07 local) |
|---|---|
| VM | "Windows 10 x64" |
| Power state | **Running.** It was powered off on 2026-11-15 |
| Position in the snapshot tree | After a snapshot named **"Snapshot 15", created 2026-11-16 22:02:10** — five minutes before the inspection. Someone else started the VM and took it |
| Snapshot before that | "Before-Argon4-PhaseD-Hotfix", created 2026-11-11 23:03:18 |
| Branch the VM is on | Before-Argon4-StageA → After-Argon4-PhaseC-Verified (2026-11-10 14:00:10) → Before-Argon4-Phase… → Before-Argon4-PhaseD → Before-Argon4-PhaseD-Hotfix → Snapshot 15 → current state |
| Other branch | Before-Argon4-StageA → Before-Argon4-PhaseB |
| Older snapshots (seen 2026-11-08) | Snapshot 1, before-rustward-install, rustward-working-before-kingston-test, rustward-observer-before-guided-test, rustward-before-phase5-…, rustward-before-phase6-…, rustward-phase6-before-profile-test, rustward-phase6-before-kingston-retest |
| Guest desktop | A RustWard shortcut and several RustWard installers and archives from other versions. Which version is installed, and which Windows policy is in force, is **not known** |

Consequences:

1. The VM is in use by another session. Running tests in it now would
   interfere with that work and would test an unknown mixture of versions.
2. The current state is not a clean machine. A fresh-installation test
   cannot be made in it.
3. The 1.1.1 MSI refuses to install over a newer version (its upgrade table
   detects a downgrade). If 1.2.x is installed in the current state, 1.1.1
   cannot be installed there at all.

## 2. Rules

- No snapshot is reverted, restored or deleted without the owner's explicit
  approval, named snapshot by named snapshot.
- New snapshots are only ever added.
- The Windows 11 host and all workstations stay untouched.
- Every Windows policy change is made by the owner, by hand, in the guest.
  RustWard's automatic application stays off for the whole run.
- No PIN, password or recovery key is typed by the assistant. The owner
  creates the RustWard administrator account in the guest.
- Only dedicated test sticks. No device with data that is needed.
- Every result is recorded as PASS, FAIL, BLOCKED or NOT RUN, with where it
  ran. Missing hardware is BLOCKED, never PASS.

## 3. How to get a clean machine without losing the existing state

| Option | What happens to the existing VM | Needs |
|---|---|---|
| **A (recommended): linked clone** of the snapshot `before-rustward-install` into a new VM "RustWard-1.1.1-validation" | Nothing. The existing VM, its snapshots and its current state are not touched | Owner's approval to create a VM; a few GB on drive D:; VMware may require the source VM to be powered off while the clone is created |
| B: revert the existing VM to `before-rustward-install` | The current state is left; it survives only as "Snapshot 15" | Owner's explicit approval of the revert; the other session must have stopped |
| C: test in the current state | Unknown versions and policy; no fresh-install test possible | Not recommended |

## 4. Stages

Files under test: `dist\v1.1.1\` built from commit `e131993`, checksums in
`TEST-RESULTS-V1.1.md`. They are carried into the guest as a read-only ISO.

| Stage | Steps | Who | Policy change |
|---|---|---|---|
| 0 Baseline | Confirm VM name and snapshot; take snapshot `rw111-00-clean`; record Windows build, `gpresult`, Device Installation Restrictions (expected: not configured), Device Manager disk and USB lists | Assistant, read-only | No |
| 1 Fresh install | Verify MSI checksum in the guest; install; service state; hashes of installed executables against section 1.4 of the test results; Event Log source; data-folder permissions | Assistant; owner approves the UAC prompt | No |
| 2 First start | Owner creates the administrator account. Then: dashboard shows *Simulation*; automatic application off; Windows policy still not configured; start, close, restart the application; stop and start the service | Owner + assistant | No |
| 3 Inventory | Compare *Devices* with Device Manager: internal disk listed as protected; virtual keyboard and mouse not listed as storage. Connect the Kingston test stick: listed, decision *deny*, evidence "RustWard decision", lifecycle still *Simulation* | Assistant | No |
| 4 Gate | With automatic application off, *Apply to Windows* is refused; Windows policy unchanged; refusal in the audit trail | Assistant | No (a refused request) |
| 5 Kingston regression | Snapshot `rw111-05-before-kingston`. Prepare session → **owner applies the checklist in gpedit and runs gpupdate** → reconnect → Verify application → Device Manager shows the stick refused → lifecycle *Verified enforced* | Owner applies; assistant observes | **Yes — needs explicit authorization** |
| 6 Access by hand | Denied stick does not appear in File Explorer. Read/write: only "not accessible" can be shown for a denied stick | Owner | No |
| 7 Rollback | **Owner returns the policy to the baseline in gpedit**, gpupdate, reconnect → Verify rollback → stick usable; create, read and delete one small test file on it → lifecycle *Rolled back* | Owner applies; assistant observes | **Yes — needs explicit authorization** |
| 8 Upgrade | From `rw111-00-clean`, in a second linked clone or after approval to return to that snapshot: install the 1.1.0 MSI, create an account, then install 1.1.1 over it; data kept; automatic application off | Assistant + owner | No |
| 9 Internal disk | Add a second virtual SATA disk whose model text contains a denied brand; the plan must leave the matching identifier out and say so. Requires editing the clone's settings | Assistant, in the clone only | No |
| 10 Peripherals | A USB keyboard and mouse passed through to the guest keep working during stage 5. A USB printer, if one is available | Owner provides hardware | No |
| 11 Uninstall | Uninstall; service gone; data folder kept; Windows policy unchanged | Assistant | No |
| 12 Native tests and timings | `RUN-NATIVE-TESTS.cmd` in a non-elevated shell, if the Rust toolchain is in the guest; otherwise NOT RUN. Timings from the Diagnostics screen | Assistant | No |

## 5. Stop conditions

- An internal disk, controller, keyboard or mouse appears as affected in a
  checklist or plan.
- The guest shows a Windows policy that nobody in this run applied.
- Anything requires a revert that was not approved.
- The other session becomes active in the same VM.

## 6. Not possible in this run, whatever the VM state

| Test | Reason |
|---|---|
| Allowed-device behaviour with verified SanDisk hardware | No stick that reports SanDisk identifiers has been verified |
| TÜBİTAK / SIR II | No device, no identifiers |
| Windows 11, physical workstation | Not available for policy tests |
