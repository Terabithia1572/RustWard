# Architecture

Applies to RustWard 1.1.1.

## 1. Processes and trust boundaries

```text
 Desktop application (user session, started elevated for policy actions)
   React + TypeScript  ──invoke("ipc_call")──►  Tauri shell (Rust)
   No file system, shell or network access.        one validated command
                                                        │
              named pipes, local only                   │
   \\.\pipe\RustWard.Status.v1  read-only requests ◄────┤
   \\.\pipe\RustWard.Admin.v1   SYSTEM + Administrators ◄┘
                                   │
 ══════════════ privilege boundary (Windows token checked by the service) ═════
                                   │
 rustward-service.exe  (Windows service, LocalSystem)
   authorization → validation → request handling → audit
   ├─ inventory          reads Windows device state (SetupAPI), read-only
   ├─ policy engine      decides allow / deny, explains
   ├─ observer           reads Device Installation Restrictions, read-only
   ├─ lifecycle          derives the enforcement state from the two reads
   ├─ writer (gated)     Local Group Policy; refused unless an administrator
   │                     enabled automatic application
   └─ storage            SQLite: policy, settings, sessions, audit chain
                                   │
 rustward-notifier.exe (user session)  shows a desktop notice on a denial
```

The desktop application cannot perform a privileged Windows operation by
itself. It has one command, which forwards a typed request to the service.
The service decides whether the caller may make that request.

## 2. Crates

| Crate | Responsibility | Touches Windows |
|---|---|---|
| `rustward-core` | Device classification, brand identification, policy evaluation, explanations. Pure logic. | No |
| `rustward-enforcement` | Policy plan compiler (identifier lists, internal-disk exclusions, ownership), observer model, lifecycle state machine, device access states. Pure logic. | No |
| `rustward-windows` | SetupAPI inventory, policy reader, Group Policy writer, Event Log, DPAPI, service host, device notifications. All `unsafe` interop lives here. | Yes |
| `rustward-inventory` | Command-line inventory and diagnostics tool. | Read-only |
| `rustward-storage` | SQLite store, settings, hash-chained audit trail, retention, backup. | No |
| `rustward-ipc` | Request and response types, validation, authorization levels, named-pipe transport. | Pipes |
| `rustward-app` | Request handling: sessions, sign-in, guided workflow, plan application, rollback, lifecycle recording, localisation. | Through traits |
| `rustward-service` | The Windows service: wiring, timers, pipe servers. | Yes |
| `rustward-notifier` | Desktop notifications in the user session. | Yes |
| `rustward-ui-bridge` | Client side of the pipe for the Tauri shell; development backend for tests. | Pipes |
| `apps/rustward-desktop` | Tauri 2 shell and the React user interface. | No |

Windows access in `rustward-app` goes through traits (`GpoBackend`, the
policy source, the inventory source). Tests replace them with doubles; the
service wires the real implementations.

## 3. Types that carry the guarantees

| Type | Guarantee |
|---|---|
| `DeviceRecord` | What Windows reported for one device: instance ID, hardware and compatible IDs, class, enumerator, driver service, manufacturer and friendly names, parent, presence, problem code |
| `IdentityConfidence` | `corroborated`, `single_source`, `ambiguous`, `conflicting`, `generic`, `missing`, `not_evaluated` — never "genuine" |
| `LifecycleState` | The eleven enforcement states. Produced only by `lifecycle::derive(facts)`; no request can set it |
| `LifecycleFacts` | The inputs: is this Windows evidence, could policy be read, do rules exist, does the read-back match, how many connected devices does Windows refuse now, session and rollback facts |
| `DeviceAccessState` | Detected / not connected / installation allowed / installation denied by Windows / driver failed for another reason / inaccessible / accessible-untested; read and write are always "not tested" |
| `CompoundPolicyPlanView` | Identifiers to deny and allow, what Windows already holds, which entries RustWard owns, which identifiers were left out to protect an internal disk |

## 4. State model

```text
 Simulation ─► PolicyDraft ─► Prepared / AwaitingAdministrator
                                   │ (policy appears in Windows)
                                   ▼
                                Applied ─► VerificationPending ─► VerifiedEnforced
                                   │              │
                                   └──────► VerificationFailed
 any applied state ─► RollbackPending ─► RolledBack
 policy unreadable ─► Unknown
```

- The state is recomputed from Windows on every service tick and after each
  administrator request. Reading the dashboard computes it but records
  nothing.
- A change is appended to the audit trail (`enforcement_state_changed`) with
  the previous state, the facts, and whether the change followed RustWard's
  workflow.
- `VerifiedEnforced` requires a read-back that matches **and** a connected
  device Windows refuses now. An exhaustive test over all fact combinations
  proves no other path leads to it.

## 5. Request flow for a privileged action

1. The desktop application sends a typed request through `ipc_call`.
2. The Tauri shell validates its shape and forwards it over the admin pipe.
3. The service takes the caller's Windows identity from the pipe, not from
   the request, and checks the required level.
4. The RustWard session token is checked for administrator requests.
5. The request is validated (lengths, characters, identifiers, versions).
6. The handler runs. Anything that would change Windows asks for the
   backend; with automatic application off, the backend refuses.
7. The result and, for failures and refusals, the reason are recorded.

## 6. Storage

`%ProgramData%\RustWard\` — one SQLite database (WAL): policy revisions,
settings (one JSON document; new fields take safe defaults on upgrade),
guided sessions with their baselines, users, and the audit trail. Audit
records are append-only by trigger and chained by SHA-256.

## 7. Design rules

1. Default deny; no fallback to allow.
2. Identity is reported, never proven; confidence is shown.
3. A decision is not evidence. Evidence comes only from reading Windows.
4. Nothing is recorded as done unless it was read back.
5. Nothing in Windows is changed unless an administrator enabled it and
   requested it; the default route is administrator-guided.
6. Never emit a rule that matches an internal disk.
7. Remove only what RustWard applied.
8. Offline: no network code, all assets bundled.

## 8. Technology

Rust 2024 edition, `windows-sys`, SQLite (`rusqlite`, bundled), Argon2,
SHA-2; Tauri 2, React 19, TypeScript, Tailwind CSS 4, Vite, Vitest; WiX 3
for the MSI.
