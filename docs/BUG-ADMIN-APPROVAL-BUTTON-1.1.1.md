# Bug report — the administrator approval button gave no response (1.1.1)

**Reported:** 2026-11-16. **Build affected:** 1.1.1 built from `e131993`
(and the superseded build from `24d5914`).
**Button:** *Allowed devices* → policy plan → **Windows'a Uygula** →
dialog → **"Yönetici Olarak Onayla ve Windows'a Uygula"**
(*Authorize & Apply to Windows*).

Diagnosis was done by reading the code and by an automated reproduction
against a fake backend. The reporter's VM was not touched and no Windows
policy or registry value was read or written.

## 1. What happened, layer by layer

| Layer | Finding |
|---|---|
| React component, click handler | `PolicyPlanCard.handleApply` in `apps/rustward-desktop/src/pages/Manufacturers.tsx`. **It was called.** Proven by a test that records the request |
| Button conditions | The first button was enabled: `plan.can_apply` was true. The dialog button had no disabled condition |
| Frontend state | `useAction().run` (`src/lib/hooks.tsx`) set busy, awaited, caught the error into `action.error`, cleared busy. Correct |
| Tauri command | `ipc_call` — registered, permitted, invoked (`src-tauri/src/main.rs`). Correct |
| Serialization | `{type: "apply_compound_policy", retroactive, expected_policy_version}`. Correct |
| Service handler | `AppService::apply_compound_policy_direct` in `crates/rustward-app/src/guided.rs` |
| Authorization | Passed (elevated administrator, signed in) — otherwise the result would have been `unauthorized`, with the same invisible symptom |
| **Automatic-application gate** | **The request stopped here.** `check_desktop_capability()` found automatic application off (the 1.1.1 default) and the handler returned an error. This is the intended refusal |
| Elevation / helper | None exists in the product |
| Windows policy write, read-back | Not reached. **Nothing was written to Windows** |
| Audit record | **None was written for the refusal** (defect 3) |
| Response | `{code: "unavailable", message: "GPO capability check failed: Automatic application is off: …"}` — English only (defect 2) |
| **Error rendering** | **The result was invisible** (defect 1) |

## 2. Root cause

The click worked and the service refused correctly. Three defects made the
refusal look like "nothing happened":

1. **The error was rendered behind the dialog.**
   `PolicyPlanCard` rendered `{action.error && <ErrorNotice …/>}` in the
   card, while the confirmation `Dialog` (`src/components/ui.tsx`) covers
   the page with a fixed, dimmed layer. On failure `handleApply` left the
   dialog open (it closed only on success). The only message was under the
   modal layer. *This is the cause of "no visible response".*
2. **The refusal was not typed and was mislabelled.** The service used
   `ErrorCode::Unavailable`, the code for an unreachable service. The
   desktop therefore titled it "RustWard hizmetine ulaşılamıyor / RustWard
   hizmeti yanıt vermiyor", followed by an English sentence.
3. **The refusal was not recorded** in the audit trail.

And one design defect that led the user into the dead end:

4. **The plan offered an action the service was going to refuse.**
   `can_apply` is computed in `rustward-enforcement/src/compound_policy.rs`
   from the plan alone (something to apply, no conflict). It did not know
   about the gate, so the button was enabled.

Classification asked for in the brief: the button was **not disabled**, **not
disconnected**, did **not fail in IPC, service or elevation**. It was
**rejected by the gate**, and the rejection was not shown.

## 3. Reproduction

1. Install 1.1.1 (build `e131993`), start elevated, sign in as administrator.
   Automatic application is off (default).
2. *Allowed devices*: a plan with at least one deny rule (Kingston is denied
   by default).
3. **Windows'a Uygula** → **Yönetici Olarak Onayla ve Windows'a Uygula**.
4. Observed: the button flickers; the dialog stays; no message is visible.
   After closing the dialog an error box is found lower on the page.

Automated reproduction, before the fix (fake backend returning the service's
real answer): request sent 1; dialog still open; alerts on page 1; **alerts
inside the dialog 0**; alert text "RustWard hizmetine ulaşılamıyor. RustWard
hizmeti yanıt vermiyor. GPO capability check failed: …". The new tests in
`adminApply.test.tsx` fail 18 of 20 against the unfixed page.

## 4. What was changed

| File | Change | Why |
|---|---|---|
| `crates/rustward-ipc/src/lib.rs` | New `ErrorCode::FeatureDisabled`; `IpcError::with_tr` | A typed, actionable rejection that is not "service unavailable" |
| `crates/rustward-app/src/guided.rs` | `WriteRefusal`, `write_refusal()`, `refuse_windows_change()`; called first in apply, block one device, restore, roll back, recover device | Refuse before any work; one audit record `windows_change_refused` per refusal; message in Turkish and English; nothing half-saved |
| same | `get_compound_policy_plan` sets `can_apply = false` and the reason when the service would refuse | The plan no longer offers what will be refused |
| same | `AUTOMATIC_WRITER_SECURITY_HOLD = Some("S-7")` | The built-in writer cannot be reached while finding S-7 is open, whatever the switch says |
| `crates/rustward-app/src/lib.rs` | Enabling the switch for the built-in writer is refused (`feature_disabled`) and recorded (`automatic_application_enable_refused`); settings view carries the hold | The switch cannot activate a writer with an open finding; the screen can say why |
| `crates/rustward-ipc/src/messages.rs` | `SettingsView.automatic_application_hold` (optional, read-only) | As above |
| `crates/rustward-app/src/l10n.rs` | Turkish text for the new code | |
| `apps/rustward-desktop/src/pages/Manufacturers.tsx` | The result is shown **inside the dialog**: "request sent, waiting" while busy; the error with "nothing was applied" on failure; the confirm button is disabled while busy; the page-level notice only when the dialog is closed | Every click ends in a visible result |
| `apps/rustward-desktop/src/components/ui.tsx`, `i18n/tr.ts`, `i18n/en.ts` | Titles for `feature_disabled`, `internal`, `client`; new texts | Clear Turkish and English wording |
| `apps/rustward-desktop/src/pages/Settings.tsx` | Switch locked with the reason while the hold is present | A disabled control explains itself |
| `apps/rustward-desktop/src/pages/Readiness.tsx` | Shows the service's own reason for not changing Windows | No "can be turned on in Settings" while it cannot |
| Documents | README (EN/TR), administrator guide, rollback guide, installation, enforcement, limitations, security review §4b, portable README | They said the switch could be turned on |

Nothing was changed in the Windows writer (`gpo_writer.rs`). No security
check was removed or weakened; the gate became stricter.

## 5. Results a click can now end in

| Outcome | Shown as | Audit record |
|---|---|---|
| Request submitted / waiting for the service | "İstek hizmete gönderildi; yanıt bekleniyor…" in the dialog; button disabled | — |
| Feature disabled by the security gate | "Güvenlik kapısı isteği reddetti — Windows değiştirilmedi" + reason | `windows_change_refused` |
| Administrator authorization denied | "unauthorized" title + reason | `authorization_failed`, recorded by the request pipeline |
| Service unavailable | "RustWard hizmetine ulaşılamıyor" + the service state | none possible (service not reached) |
| IPC failure / timeout | "Zaman aşımı" or "İstek hizmete iletilemedi" | none possible |
| Policy validation failed | validation title + the offending value | — (request rejected before any change) |
| Windows application failed | "İşlem hizmette başarısız oldu" + reason | `compound_enforcement_mutation_started`, then failure — **not reachable in 1.1.1** (writer locked) |
| Read-back verification failed | same title + "does not match" | `compound_enforcement_apply_unverified` — **not reachable in 1.1.1** |
| Successfully applied and verified | dialog closes; success notice | `compound_enforcement_applied` — **not reachable in 1.1.1** |
| Waiting for administrator approval / UAC cancelled | **Not applicable: the product has no UAC flow.** The application must be started elevated. See `SECURITY-REVIEW-V1.1.md` §4b | — |

## 6. Tests

All against mocks. **They prove the workflow of the user interface and the
service's refusal logic. They do not prove anything about Windows.**

| Test | Where |
|---|---|
| Click handler called; exactly one typed request | `adminApply.test.tsx` |
| Success closes the dialog and shows the notice | same |
| Waiting state; no double submission | same |
| Seven failure kinds × Turkish and English: result inside the dialog, no success claim, button usable again | same (14 tests) |
| A gate refusal is never labelled "service unreachable" | same |
| Error still visible after closing the dialog; non-typed errors shown | same |
| Blocked plan: button disabled, reason on the page, no request sent | same |
| Settings switch locked with reason | same |
| `apply_compound_policy` through the real Tauri command layer: malformed → `invalid_request`, signed out → `unauthorized`, signed in → explicit typed result; unregistered command rejected | `src-tauri/src/main.rs` |
| Gate off: typed code, Turkish and English text, two audit records, plan not applicable, backend never called | `v11_enterprise.rs::v111_nothing_is_written_while_automatic_application_is_off` |
| Built-in writer: switch cannot be enabled; refusal audited; nothing saved | `ipc_security.rs::v111_the_builtin_writer_cannot_be_enabled_while_the_security_finding_is_open` |
| Built-in writer: apply and rollback refused, audited, no "started" or "applied" record; non-administrator → `unauthorized` | `ipc_security.rs::v111_a_request_to_change_windows_ends_in_a_typed_audited_refusal` |
| Switch stored on by an earlier build: unrelated settings still save; switch can be turned off; not on again; Windows changes still refused | `ipc_security.rs::v111_a_switch_stored_on_by_an_earlier_build_never_blocks_saving_settings`, `adminApply.test.tsx` (settings, stored on) |
| Existing: enabling with a test double, write failure, read-back mismatch, rollback failure | `v11_enterprise.rs` (unchanged, pass) |

Not tested, because it does not exist: UAC prompt, UAC cancellation.

## 6a. Follow-up defect found while verifying this fix (2026-11-17)

The first version of this fix (`d834ae9`) introduced a regression for one
upgrade path. The 1.1.1 build from `e131993` still allowed an administrator
to turn automatic application on. After an upgrade to a build with the
security hold, the stored value stays `true`, and:

- the service refused **every** settings save, because each save carries the
  stored `true` and the check did not distinguish "keep" from "turn on";
- the settings screen locked the switch whenever the hold was present, so it
  could not be turned off either.

Result: language, retention and session settings could no longer be saved.
Windows was never at risk — the hold refuses every Windows change whatever
the switch says.

Fix: the service refuses only a change from off to on
(`crates/rustward-app/src/lib.rs`, `Request::UpdateSettings`); the screen
lets the switch be turned off but not on while the hold is in force
(`apps/rustward-desktop/src/pages/Settings.tsx`). Both were proven failing
by a test before the change and passing after.

## 7. Remaining blockers

1. **RustWard 1.1.1 cannot apply policy to Windows by itself.** With the
   fix the button is disabled and says so. One-click application is
   **BLOCKED** until S-7 is resolved and a writer design is reviewed and
   verified on Windows (`SECURITY-REVIEW-V1.1.md` §4a, §4b).
2. Rebuilt on 2026-11-18 from `cd681c9`, which contains this fix and the
   follow-up of §6a (`TEST-RESULTS-V1.1.md` §1.4). The `e131993` files are
   superseded.
3. Nothing in this fix has been seen on Windows.

## 8. Working user interface is not Windows enforcement

After this fix the button behaves correctly: it is disabled with a reason,
and if a request is sent anyway it ends in a visible, truthful result and an
audit record. That is a statement about RustWard's own screens and records.
Whether Windows blocks a device is a separate fact, established only by
applying a policy by hand in the VM and observing Windows — which has not
been done for 1.1.1.
