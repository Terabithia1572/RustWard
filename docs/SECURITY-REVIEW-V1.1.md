# Security review — RustWard 1.1.x

**Reviewed:** tag `v1.1.0` and branch `release/v1.1.x-completion` (1.1.1).
**Method:** code reading and automated tests on Linux. **Nothing in this
review was executed on Windows.** Statements about Windows behaviour are
derived from the code and from Microsoft's documented behaviour, and are
marked where they need confirmation in the test VM.

## 1. Summary

| Area | Result |
|---|---|
| Desktop application attack surface | Good: one validated command, strict content policy |
| IPC authorization | Good: enforced in the service, by Windows token and by RustWard sign-in |
| Policy writing (automatic application) | **Conditional.** Gated, off by default, audited. Not approved for unattended production use: findings S-7 and the missing Windows verification remain |
| Internal disk safety | Fixed in 1.1.1 (was critical in 1.1.0); verified by automated tests only |
| Truthfulness of status | Fixed in 1.1.1: state is derived from Windows evidence |
| Audit trail | Tamper-evident, not tamper-proof |
| Code signing, tamper protection | **None.** Not claimed anywhere |
| Dependencies | No known vulnerability in shipped dependencies |

**Verdict on automatic application:** the review does **not** pass it for
enabled-by-default use. 1.1.1 therefore ships with it off, and the
administrator-guided workflow is the default route. An administrator can
turn it on knowingly; that act is recorded.

## 2. The restriction this review starts from

An earlier automatic policy writer was stopped in security review, and the
project brief requires that automatic application stays disabled until a
review passes and the implementation is independently verified.

Found in the released code (`v1.0.0`, `v1.1.0`): an automatic writer was
present and active (`rustward-windows/src/gpo_writer.rs`, called from
`rustward-app/src/guided.rs`). The constant that was meant to gate it
(`rustward_enforcement::ACTIVATION_ENABLED = false`) was not consulted by
those calls. 1.1.0 therefore did not meet the stated condition.

1.1.1 does not add, extend or replace any write path. It restricts the
existing one.

## 3. Findings

| # | Severity | Finding in 1.1.0 | 1.1.1 |
|---|---|---|---|
| S-1 | Critical | A brand-level deny identifier (for example `SCSI\DiskKINGSTON`) also matches an internal SATA disk of that brand; rules were applied retroactively | **Fixed.** The compiler never emits an identifier that matches a connected disk that is not provably USB-attached. Startup re-application re-checks stored rules against the current inventory and refuses on a match or on an empty inventory |
| S-2 | High | The pre-apply safety checklist was fixed text, identical on every machine | **Fixed.** Computed from the inventory |
| S-3 | High | An invalid `Registry.pol` was overwritten with an empty header, discarding every local machine policy | **Fixed.** The file is only inspected; a problem blocks the write and is reported |
| S-4 | High | A failed device restart silently fell back to removing the device | **Fixed.** Failure is reported; the administrator reconnects the device |
| S-5 | High | The service re-applied the stored policy at every start, unattended | **Fixed.** Off by default; needs two administrator switches; otherwise drift is only reported |
| S-6 | Medium | Rollback removed any entry starting with `USBSTOR\` or `SCSI\DISK`, including entries created by hand | **Fixed.** Only entries RustWard applied are removed; the comparison with Windows uses the same ownership rule |
| S-7 | Medium | Policy is written through the Group Policy interface **and** directly into `HKLM\SOFTWARE\Policies\…\DeviceInstall\Restrictions`; in rollback, errors of the supported interface are discarded | **Open.** Code path, impact and options in section 4a |
| S-8 | Medium | `ACTIVATION_ENABLED = false` and its documentation claimed no write path existed | **Fixed.** Documentation corrected; a real runtime gate exists |
| S-9 | Low | A unit test would have run `pnputil` on a Windows build machine | **Fixed** |
| S-10 | High | Apply and rollback were recorded as successful when no backend existed or the write was not confirmed | **Fixed.** Success is recorded only after Windows was read back and equals the plan; otherwise the request fails and a critical event is recorded |
| S-11 | High | The dashboard reported "protection verified" for a policy with no device evidence | **Fixed.** Only an observed Windows denial under a verified policy counts |
| S-13 | Low | The LocalSystem service started `pnputil.exe` by bare name, resolved through the search path | **Fixed.** Absolute `%SystemRoot%\System32` path |
| S-12 | Low | Developer test toolchain (Vitest 3 / tinypool) has published advisories | Open. Not shipped; shipped dependencies: 0 advisories (`npm audit --omit=dev`, `cargo deny`) |

## 4. Automatic application — privilege boundary and residual risk

| Aspect | State in 1.1.1 |
|---|---|
| Who can enable it | A Windows administrator, elevated, signed in as a RustWard administrator |
| Default | Off; off after upgrade from 1.1.0 |
| Enforcement of "off" | A single choke point hands every write path a backend that refuses. Tested |
| What it can change when on | Device Installation Restrictions values owned by RustWard; restart and rescan of a USB storage device (instance IDs starting with `USB\` or `USBSTOR\` only). Nothing else |
| Arbitrary commands | None. `pnputil.exe` is started by its absolute System32 path (1.1.1; by bare name in 1.1.0, finding S-13) with fixed arguments and a validated instance ID. No shell, no PowerShell, no command string from the user interface |
| Audit | Enabling, disabling, every attempt, result, read-back, rollback, failure |
| Rollback | Removes only RustWard's entries; verified by reading Windows |
| Failure modes | Write fails → request fails, recorded. Read-back differs → request fails, critical event. Restart fails → reported, no removal. Policy file invalid → refused |

Residual risk that keeps the verdict conditional:

1. **S-7, the direct `HKLM` write.** It duplicates what the Group Policy
   interface already does and is outside the supported interface. It can
   disagree with the Group Policy store after a refresh. Removing it changes
   the behaviour that was observed to work in the VM, so it must be changed
   and tested together, on Windows. Not done.
2. **No Windows run of 1.1.1.** The gate, the internal-disk check and the
   read-back are proven against test doubles.
3. **The service runs as LocalSystem.** A lower-privileged account cannot
   write machine policy, so this is inherent to the automatic route. The
   guided route does not need it.
4. **Local administrators are outside the threat model.** An administrator
   can change policy without RustWard; RustWard detects and records the
   difference but cannot prevent it.

## 4a. Finding S-7 in detail — the direct registry write

Investigated 2026-11-16 by reading the code. **Nothing was changed in the
writer and nothing was executed.** The finding stays open.

### Code path

All in `crates/rustward-windows/src/gpo_writer.rs`, reached only through
`effective_gpo_backend()` in `crates/rustward-app/src/guided.rs`, which
refuses while automatic application is off.

| Caller in `guided.rs` | Request |
|---|---|
| `apply_compound_policy_direct` | Apply the brand policy plan |
| `apply_device_block_direct` | Block one device |
| `restore_device_policy_direct`, `rollback_compound_policy_direct` | Roll back |
| `reconcile_startup` | Re-apply at service start (second switch) |

**Apply** — `apply_compound_policy_preserving`:

1. Opens the local machine policy object through the documented interface
   (`IGroupPolicyObject::OpenLocalMachineGPO`, `GetRegistryKey`).
2. Writes the restriction values into that object's own hive
   (`write_compound_restrictions_hive(h_gpo_root, …)`). Supported.
3. `IGroupPolicyObject::Save` — writes `Registry.pol` and raises the policy
   version. Supported. An error here stops the operation.
4. **Writes the same values a second time, directly, under
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`**
   (`write_compound_restrictions_hive(HKEY_LOCAL_MACHINE, …)`). The source
   comment gives the reason: the values should be visible to device
   installation immediately, without waiting for policy processing.
5. Forces a machine policy refresh (`RefreshPolicyEx`) and a device rescan
   (`pnputil /scan-devices`).

**Roll back** — `restore_compound_policy_preserving`:

1. Steps 1 to 3 as above, but **every error is discarded** (`let _ = …` on
   the hive write and on `Save`).
2. Direct write or delete under `HKLM\SOFTWARE\Policies\…\Restrictions`.
   This is the only step whose error is returned.
3. Policy refresh and device rescan.

### Impact

| # | Effect | Severity |
|---|---|---|
| a | In apply, step 4 is redundant when steps 3 and 5 work: Windows' own policy processing writes the same values. It is a shortcut around the wait, and it is the kind of write the project's security boundary names ("direct registry modification as a substitute for supported policy management"). | Medium |
| b | In rollback the roles are reversed: the supported store may fail silently and the direct write decides the result. If `Registry.pol` still holds the entries, the refresh that follows immediately can put them back. The policy would return after a rollback that looked successful. | Medium–High |
| c | Two stores can disagree. `gpresult` and the Group Policy editor show the policy store; device installation reads the registry. An administrator checking with Windows tools can see a different state from the one in force. | Medium |
| d | The clean-up helper deletes the whole `DenyDeviceIDs` list and the `AllowDeviceIDs` and `AllowDenyLayered` values. It is called only when nothing is left to preserve, so entries of others are not removed, but this depends on the ownership logic in the caller being right. | Low |
| e | On a domain-joined machine a domain policy would overwrite the direct values at the next refresh. Out of scope for the target (standalone machines) but not guarded. | Low |

What limits the impact in 1.1.1: the path cannot run unless an administrator
turned automatic application on; after apply and after rollback the service
reads Windows back and records success only when the values match; the
lifecycle is recomputed from Windows on every service tick, so a policy that
returns is recorded as a change that did not come through RustWard. These
detect effect (b); they do not prevent it.

### Remediation options

| Option | Change | Cost and risk |
|---|---|---|
| A | Remove the direct write from apply and rollback. Rely on `Save` and the forced refresh, then wait a bounded time for the values to appear and report "applied, waiting for Windows" if they do not. | The correct end state. Changes behaviour that was observed to work in the VM; the refresh is asynchronous, so the wait and its failure message must be tested on Windows 10 and 11. |
| B | Keep the direct write, but make every policy-store error in rollback fatal and reported. | Small. Removes effect (b). Keeps effects (a) and (c). |
| C | Remove the automatic writer from 1.1.x; ship the administrator-guided route only. | No write path left. Loses the one-click apply that 1.0 and 1.1.0 advertised. |
| D | Leave the code as it is, off by default. | **Current state.** Acceptable only because the default route does not use it. |

Recommendation: B together with A, implemented and tested in the Windows VM
in one step; until then D. No option was implemented in this review,
because none can be verified without running on Windows, and an untested
change to a privileged write path is worse than a documented one.

## 5. Desktop application

| Item | Finding |
|---|---|
| Commands exposed to the web view | One: `ipc_call`. Requests are validated and typed before they reach the pipe |
| Tauri capabilities | `allow-ipc-call` only. No file system, shell, HTTP or opener access |
| Content Security Policy | `default-src 'self'`; no inline script; no remote origin |
| Global Tauri object | Disabled |
| Privileged operations in the desktop process | None. It cannot write policy or run commands; it asks the service |
| Remote assets | None; checked by `scripts/check-offline-assets.mjs` |

## 6. IPC and authorization

| Item | Finding |
|---|---|
| Transport | Two local named pipes. Status pipe: read-only requests. Admin pipe: SYSTEM and Administrators only (DACL) |
| Caller identity | Taken from the Windows token of the connecting process by the service; never from the request |
| Second factor | RustWard sign-in (Argon2id password hash; session token; idle timeout; lockout after 5 failed attempts for 5 minutes) |
| Validation | Every request is validated before handling; refused requests are recorded, rate-limited to protect the log |
| Missing administrator rights | Refused in the service (`Unauthorized`), tested through the real request pipeline |
| Not verified on Windows for 1.1.1 | Pipe DACLs and token checks execute only on Windows |

## 7. Data at rest and logging

| Item | Finding |
|---|---|
| Location | `%ProgramData%\RustWard`, SYSTEM and Administrators only (set by the MSI) |
| Secrets | Password hashes (Argon2id) and a DPAPI-sealed recovery verifier. No plaintext passwords |
| Audit trail | SQLite, append-only triggers, SHA-256 hash chain, mirrored to the Windows Event Log |
| Integrity limit | An administrator can alter the database and recompute the chain. Tamper-evident only |
| Logged personal data | Windows user name and RustWard user name of the actor. No file names or contents of USB devices, no passwords, no tokens |
| Device serial numbers | Present in instance IDs inside the local database and exports. Treat exports as internal |

## 8. Installer and service

| Item | Finding |
|---|---|
| Installer | Per-machine MSI; needs administrator rights |
| Service | `RustWardService`, LocalSystem, automatic start, restart on failure |
| Uninstall | Removes program and service. **Does not remove applied Windows policy.** Keeps the data folder |
| Signing | **Unsigned.** Integrity relies on the published SHA-256 values |
| Update mechanism | None. Updates are installed by hand |
| Install / upgrade / uninstall on 1.1.1 | See `TEST-RESULTS-V1.1.md` |

## 9. Code-level notes

- `unsafe` is confined to Windows interop modules in `rustward-windows`,
  `rustward-ipc` (pipes) and the notifier; all other crates forbid it.
- No network code. No telemetry.
- Dependency licences and advisories are checked by `cargo deny` for the
  Windows target (pass).

## 10. Not reviewed in depth

- The sign-in implementation beyond its structure and tests.
- The notifier process.
- The data quality of the 52-brand catalog.
- Behaviour under a hostile local administrator (out of scope by design).

## 11. Conditions for passing automatic application later

1. Resolve S-7 by option A and B of section 4a and re-test.
2. Run apply, read-back, rollback and startup behaviour of 1.1.1 in the
   Windows 10 VM, including a machine state with an internal disk of a
   denied brand (a second virtual SATA disk with a matching model string is
   sufficient).
3. Repeat on Windows 11.
4. Have the result reviewed by someone other than the author of the change.
