# RustWard Brand-Based USB Storage Enforcement Regression — Root Cause Analysis and Fix Report

**Branch:** `fix/v1.2.1-usb-enforcement-regression`  
**Base Commit:** `8ccc34dfca2d38e4f131739ba82bbdab04879d56`  
**Known-Good Reference Tag:** `v1.1.0` (`af54af1a23d68e4f131739ba82bbdab04879d56`)  
**Scope:** Source-code-only remediation and verification (zero live Windows GPO writes, registry edits, `gpupdate`, `pnputil`, service changes, or physical/VM USB testing executed in this phase).

---

## 1. Executive Root Cause Summary

RustWard experienced a multi-layer regression in brand-based USB storage enforcement where configured brand rules either failed to enter generated Windows Group Policy (`AllowDeviceIDs` / `DenyDeviceIDs`) plans or disagreed with `rustward-core` evaluation verdicts and desktop UI state:

1. **48 of 54 Catalog Brands Dropped by `IdentityCoverage::Verified` Gating:**  
   Only 3 of 54 brands in `config/manufacturer-catalog.json` (`sandisk`, `kingston`, `vendorc`) carry `lab_verified` identifiers; 48 enforceable brands carry `vendor_documented` / `public_registry` / `unverified` `inquiry_vendor` identifiers (`IdentityCoverage::Partial` when offline), and 3 profiles (`tubitak`, `tubitak-sir-secure-flash`, `aselsan`) have `identifiers: []` (`IdentityCoverage::Unknown`). `crates/rustward-enforcement/src/compound_policy.rs` gated allowed/denied HWID emission, `expected_allowed`, and `Disabled` Layer 2 emission behind `m.identity_coverage == IdentityCoverage::Verified`, silently dropping `Samsung`, `Toshiba`, `Lexar`, and 45 other catalog brands from `AllowDeviceIDs` / `DenyDeviceIDs`. Additionally, `crates/rustward-app/src/v11.rs` emitted misleading `"unverified (not auto-promoted to allowlist)"` warnings even when a catalog brand already had deterministic catalog hardware identifiers.
2. **Permissive Text/Friendly-Name Fallback, Missing VID Conflict Checks, and Invalid Guessed Prefixes:**  
   `compound_policy.rs` contained a legacy text matcher (`dev_matches_brand_text`) that matched `friendly_name`, `description`, `bus_reported_description`, and short slug substrings, promoted connected matched device HWIDs into `has_lab_verified = true`, bypassed USB ancestor VID vs SCSI INQUIRY conflict detection, allowed U3 `CdRom` LUNs (`UsbStorageOtherType`) to match brand rules, emitted invalid/non-existent Windows GPO strings (`SCSI\Disk_____USB_SanDisk_` and `SCSI\_____USB_SanDisk_`), and failed to share the canonical evaluation engine (`resolve_technical_device_brand`) with `rustward-core`.
3. **Catalog Upgrade Clobbering, Unhydrated Startup Inventory, and Stale UI State:**  
   - `config/manufacturer-catalog.json`, `config/policy.example.json`, and `config/vm-enforcement-test-policy.json` retained `"catalog_version": "2026.11.12-v1.0.0"`, preventing automatic upgrades on existing V1.0/V1.1 databases; moreover, `sync_catalog_if_outdated` previously replaced existing built-in brand entries instead of preserving operator-added or lab-verified identifiers.  
   - `DevBackend::open_as` (`rustward-ui-bridge`), `scm.rs` (`rustward-service`), and `main.rs` console startup did not immediately call `app.refresh_inventory()`, leaving cached startup device telemetry empty before manual interaction or the first poll interval.  
   - `ManufacturersPage` (`apps/rustward-desktop/src/pages/Manufacturers.tsx`) did not subscribe to `useDeviceEpoch()`, froze `authoritativeStatus` and rollback banners on stale `lastApplyResult` after subsequent edits, and included disabled allow rules (`m.allowed && !m.denied` without `m.enabled`) inside `selectedAllowedBrandIds`.

---

## 2. End-to-End 11-Step Dataflow Trace & Break Points

| Step | Component / Path | Previous Break Point | Fixed Behavior |
|---|---|---|---|
| 1 | UI brand selection (`Manufacturers.tsx`) | `selectedAllowedBrandIds` omitted `m.enabled`, passing disabled allow rules to bulk actions. | Filters `(m) => m.allowed && m.enabled && !m.denied`. |
| 2 | Bulk preview / warnings (`rustward-app/src/v11.rs`) | Warned `"not auto-promoted"` for all non-`Verified` brands (48/54 catalog brands). | Warns only when `m.hardware_ids.is_empty() \|\| m.identity_coverage == IdentityCoverage::Unknown`. |
| 3 | Policy persistence & catalog sync (`rustward-storage/src/lib.rs`, `config/*.json`) | Version remained `2026.11.12-v1.0.0`; catalog sync dropped custom/lab-verified identifiers on built-in brands. | Bumped to `2026.11.16-v1.2.3`; `merge_catalog_brands` preserves custom brands and merges higher-verification/custom non-conflicting identifiers. |
| 4 | Startup hydration (`rustward-ui-bridge`, `rustward-service`) | `app.refresh_inventory()` not triggered on startup in `DevBackend::open_as`, `scm.rs`, or `console`. | Invokes `let _ = app.refresh_inventory();` during startup so device/brand state is hydrated before any click. |
| 5 | Device classification (`rustward-core/src/ids.rs`, `evaluate.rs`) | `parse_inquiry_identity` required short + full HWID pairs; no shared technical brand resolver between `evaluate.rs` and enforcement. | Added `extract_inquiry_vendor_fallback` (leaving `parse_inquiry_identity` unchanged) and shared `resolve_technical_device_brand`. |
| 6 | Anti-spoofing & conflict detection (`evaluate.rs`, `compound_policy.rs`) | `dev_matches_brand_text` matched friendly names/descriptions and promoted device HWIDs; VID conflicts did not fail closed in policy compilation. | Removed text matching/promotion; `dev_matches_brand_strict` and `is_device_must_deny` enforce `resolve_technical_device_brand` and isolate conflicting VID+INQUIRY devices in Layer 1 `deny_instance_ids`. |
| 7 | Non-disk LUN & internal/peripheral safety (`compound_policy.rs`) | `UsbStorageOtherType` (U3 `CdRom` LUN) could match brand allow rules. | `is_usb_disk_brand_candidate` accepts manageable USB storage nodes while excluding `DeviceCategory::UsbStorageOtherType`. |
| 8 | GPO HWID resolution (`compound_policy.rs`) | Emitted invalid guessed IDs (`SCSI\Disk_____USB_SanDisk_`, `SCSI\_____USB_SanDisk_`) and gated `Allowed`/`Disabled` HWIDs on `Verified`. | Emits valid catalog `InquiryVendor` (`USBSTOR\Disk<v8>`, `SCSI\Disk<v8>`), `HardwareId`, and matching connected non-conflicting HWIDs whenever `!ids.is_empty()`. |
| 9 | GPO layer compilation & readback sync (`compound_policy.rs`) | `matches_active_deny` used loose substring prefix checks; `Disabled` brands skipped `planned_denies`. | Emits all 51 enforceable non-allowed catalog brand HWIDs in `DefaultDeny`; checks exact GPO IDs or fixed 8-char vendor-level ID matches. |
| 10 | Live device watch & UI refresh (`Manufacturers.tsx`) | No `useDeviceEpoch()` subscription on `ManufacturersPage`. | Keyed `manufacturers`, `compoundPolicyPlan`, and `devices` resources on `${tick}-${epoch}` from `useDeviceEpoch()`. |
| 11 | Status & rollback banner accuracy (`Manufacturers.tsx`) | `lastApplyResult?.status` shadowed live `v?.authoritative_status` and persisted across subsequent edits. | Prefers live `v?.authoritative_status ?? plan?.status ?? lastApplyResult?.status`; clears stale `lastApplyResult` whenever `changed()` runs without an apply result. |

---

## 3. Comparison with Known-Good `v1.1.0` Baseline (`af54af1a`)

- **`v1.1.0` Strengths Preserved:** Strict separation of manufacturer rules vs device overrides, server-side optimistic concurrency (`expected_policy_version`), SQLite tamper-evident audit chain, Windows Service persistence, and non-bypassable readback/SetupAPI verification stages remain intact.
- **Why V1.2/V1.2.1 Regressed:** When V1.2 added candidate verification stages (`IdentityCoverage::Verified` vs `Partial` vs `Unknown`) alongside SanDisk UASP hotfixes and `DefaultDeny` layering, `compound_policy.rs` erroneously required `IdentityCoverage::Verified` before emitting catalog `InquiryVendor` rules and kept an earlier text-matching fallback (`dev_matches_brand_text`). That broke the 48 `Partial` catalog brands offline while leaving room for friendly-name spoofing. The unified fix aligns `compound_policy.rs` with `evaluate.rs`'s fail-closed technical matcher while restoring catalog-wide enforceability for all 51 brands with concrete catalog identifiers.

---

## 4. Exact vs Prefix Windows GPO Matching Analysis

Windows `DeviceInstall\Restrictions` (`AllowDeviceIDs`, `DenyDeviceIDs`, `AllowInstanceIDs`, `DenyInstanceIDs`) performs **case-insensitive exact string matching** against each multi-string element of a devnode's `DEVPKEY_Device_HardwareIds` / `DEVPKEY_Device_CompatibleIds` or its instance ID — it does **not** evaluate globs (`*`, `?`) or arbitrary prefixes:

- **Why `USBSTOR\Disk<v8>` and `SCSI\Disk<v8>` Work in Windows GPO:** For compliant SCSI INQUIRY vendors, Windows PnP itself emits the exact 8-character blank-padded vendor-level element (e.g., `USBSTOR\DiskSamsung_`, `SCSI\DiskSamsung_`) inside `DEVPKEY_Device_HardwareIds`. Writing `USBSTOR\DISKSAMSUNG_` into `AllowDeviceIDs` or `DenyDeviceIDs` is therefore an exact PnP hardware ID match.
- **Why Guessed Prefixes (`SCSI\Disk_____USB_SanDisk_`, `SCSI\_____USB_SanDisk_`) Failed:** Windows never generates `SCSI\Disk_____USB_SanDisk_` or `SCSI\_____USB_SanDisk_` for UASP bridge drives (where the INQUIRY vendor is `     USB` and the product starts with `SanDisk_3.2Gen1`), so those guessed strings matched nothing in Windows and were removed.
- **How `matches_active_deny` Handles Model-Specific GPO Denies:** While GPO emission never invents prefixes, a Windows machine may already hold a model/revision-specific deny entry (e.g., `USBSTOR\DiskVendorC_ProductCode_____3.20`) while the brand catalog rule is `USBSTOR\DISKVENDORC_`. Because the SCSI INQUIRY vendor field is strictly fixed at 8 characters after `USBSTOR\Disk` (len `20`) or `SCSI\Disk` (len `17`), `compound_policy.rs` detects conflicts when entries are equal **or** when one side is an exact 8-char vendor-level ID that matches the 8-char vendor prefix of the longer ID, eliminating arbitrary substring collisions.

---

## 5. Files Modified & Technical Summary

- `crates/rustward-core/src/ids.rs`: Added `extract_inquiry_vendor_fallback` for single-HWID storage snapshots where Windows/capture omitted the separate short vendor-level element, leaving `parse_inquiry_identity` untouched.
- `crates/rustward-core/src/evaluate.rs`: Added `TechnicalBrandResolution` and `resolve_technical_device_brand` as the single shared technical brand resolver (INQUIRY/fallback, USB parent VID + `parent_instance_id` VID lookup, UASP generic-INQUIRY + product+VID corroboration, exact `HardwareId` lookup preserving `VendorC` rules, VID+INQUIRY conflict detection, zero friendly-name matching), and updated `identity_verdict` to use it.
- `crates/rustward-core/src/policy_edit.rs`: Updated hardcoded version expectation in `add_allowed_manufacturer_bumps_versions_and_records_change` to use `s.catalog.catalog_version`.
- `crates/rustward-enforcement/src/compound_policy.rs`:
  - Removed `dev_matches_brand_text`, `has_lab_verified = true` promotion on non-catalog matches, and invalid guessed strings (`SCSI\Disk_____USB_SanDisk_`, `SCSI\_____USB_SanDisk_`).
  - Added `is_usb_disk_brand_candidate`, `dev_has_brand_conflict`, and `dev_matches_brand_strict`.
  - Removed `IdentityCoverage::Verified` gating on `Allowed` and `Disabled` rule compilation and `expected_allowed` while rejecting `IdentityCoverage::Unknown` / empty-ID brands and isolating VID+INQUIRY conflicting devices in Layer 1 `deny_instance_ids` without polluting `planned_denies`.
  - Updated `matches_active_deny` and `device_outcome` (`evaluate_install(snap, dev).is_prevented()`) and added comprehensive matrix/bulk/TÜBİTAK SIR tests.
- `crates/rustward-app/src/v11.rs`: Fixed unverified allowlist warning filter to flag only empty-ID / `IdentityCoverage::Unknown` brands instead of all non-`Verified` brands.
- `crates/rustward-storage/src/lib.rs` & `config/{manufacturer-catalog.json, policy.example.json, vm-enforcement-test-policy.json}`: Bumped `catalog_version` to `2026.11.16-v1.2.3`; added `same_brand_identifier`, `identifier_claimed_by_other`, and `merge_catalog_brands` in `sync_catalog_if_outdated` to preserve custom brands and operator/lab-verified identifiers across catalog upgrades.
- `crates/rustward-ui-bridge/src/lib.rs`, `crates/rustward-service/src/scm.rs`, `crates/rustward-service/src/main.rs`: Called `let _ = app.refresh_inventory();` during startup so device/brand status is hydrated immediately before manual clicks.
- `apps/rustward-desktop/src/pages/Manufacturers.tsx`: Subscribed to `useDeviceEpoch()`, cleared stale `lastApplyResult` on subsequent edits, prioritized live `authoritative_status`, and filtered `selectedAllowedBrandIds` with `m.allowed && m.enabled && !m.denied`.
- Regression test files updated: `crates/rustward-enforcement/src/compound_policy.rs`, `crates/rustward-storage/tests/store.rs`, `crates/rustward-app/tests/v12_policy_correctness.rs`, and `apps/rustward-desktop/src/test/v12.test.tsx`.

---

## 6. Security & Fail-Closed Design Guarantees

- **Zero Friendly-Name / Description Authorization:** Spoofed `friendly_name`, `description`, `bus_reported_description`, or 3-character brand slugs (`PNY`, `HP`) cannot authorize or match any device.
- **VID + INQUIRY Conflict Isolation:** A Kingston (`0951`) or Toshiba (`0930`/`0480`) device claiming `"SanDisk"` or `"Samsung"` INQUIRY fails closed as `ConflictingIdentifiers` in `evaluate.rs`, is forced into Layer 1 `deny_instance_ids` even when SanDisk/Samsung is allowed, and is prevented from adding spoofed HWIDs to `AllowDeviceIDs` or `DenyDeviceIDs`.
- **Single-HWID Fallback Precision:** `extract_inquiry_vendor_fallback` accepts only non-generic `<NS>\<Type>...` IDs with >= 8-char consistent ASCII vendor fields across all storage IDs and leaves `parse_inquiry_identity` unchanged (`Ven_SMI` without valid IDs remains `MissingEnforceableIdentity`).
- **U3 `CdRom` LUN, Broken Ancestry, Internal Disks, & Non-Storage Isolation:** `UsbStorageOtherType` (`CdRom` LUN), HID peripherals, `USBPRINT` printers, broken-parent `SCSI` nodes, and internal NVMe/SATA drives (including `"Samsung SSD 980 PRO NVMe"`) never enter USB deny rules and never trigger false brand allows.
- **`VendorC` Preservation:** `VendorC` remains `GenericVendorIdentity` unless explicitly configured and corroborated by VID `346D` or exact catalog HWIDs (`USBSTOR\DiskVendorC_ProductCode_____3.20`).

---

## 7. TÜBİTAK SIR & ASELSAN Protection Verification

- Verified across `v12_tubitak_sir_and_aselsan_preserve_verbatim_candidates_and_never_promote_generics` and `tubitak_sir_nine_verbatim_candidates_never_promoted_under_adversarial_devices`:
  - All 9 TÜBİTAK SIR candidate strings (`USBSTOR\Disk TUBITAK SIR_Secure_Flash0100`, `USBSTOR\Disk TUBITAK SIR Secure_Flash`, `USBSTOR\Disk TUBITAK`, `USBSTOR\TUBITAK_SIR_Secure_Flash0`, `TUBITAK_SIR_Secure_Flash0`, `USBSTOR\Gen Disk`, `GISA`, `POLA`, `Gen Disk`) remain verbatim and unpromoted (`promoted == false`, `hardware_ids.is_empty()`).
  - Even when `tubitak`, `tubitak-sir-secure-flash`, and `aselsan` are `Allowed` under `DefaultDeny` while adversarial devices present `GISA`, `POLA`, or `Gen Disk` strings in HWIDs or friendly names, **zero** generic/candidate IDs enter `allow_hardware_ids` or `deny_hardware_ids`, and unknown connected devices remain blocked in `deny_instance_ids`.

---

## 8. SanDisk `0781:55A3`, Kingston `0951:1666`, Partial Brands, & All 54 Brands Validation

- **SanDisk UASP `0781:55A3`:** Matches via corroborated UASP generic INQUIRY (`_____USB` + `SanDisk_3.2Gen1`) + catalog HWIDs without emitting non-existent guessed prefixes; transitions cleanly between `ExplicitDeny`, `Allowed`, and `Disabled` in both modes.
- **Kingston USBSTOR `0951:1666`:** Matches across full multi-HWID and single-HWID snapshots (`USBSTOR\DiskKingstonDataTraveler_3.01.00`), preserving independent `Deny` rules while switching SanDisk to `Allow`.
- **Offline `Partial` Brands (`Samsung`, `Toshiba`, `Lexar`, etc.) & Full 54-Brand Catalog:** `all_54_catalog_brands_bulk_allow_and_deny_matrix` and `v12_partial_brand_default_deny_and_startup_hydration_and_db_restart` verify that all 51 brands with catalog identifiers produce deterministic, non-generic, wildcard-free `AllowDeviceIDs` / `DenyDeviceIDs` rules with zero allow/deny overlap, while the 3 empty-ID profiles emit 0 HWIDs and honest warnings.

---

## 9. Catalog Upgrade, Startup Hydration, & Frontend State Validation

- `catalog_upgrade_from_v1_0_0_to_v1_2_3_preserves_custom_brands_and_verified_identifiers` verifies upgrading a legacy `2026.11.12-v1.0.0` DB to `2026.11.16-v1.2.3` adds SanDisk UASP rules while retaining custom brands (`acme-corp`), custom operator `HardwareId`s on `sandisk`, and `LabVerified` rank upgrades on `samsung`.
- `v12_partial_brand_default_deny_and_startup_hydration_and_db_restart` verifies persisted `DefaultDeny` + offline `Samsung` allowlist + startup `reconcile_startup()` / `refresh_inventory()` hydrates both SanDisk UASP and Kingston USBSTOR before any user click.
- `apps/rustward-desktop/src/test/v12.test.tsx` verifies `useDeviceEpoch()` automatic reloads on `ManufacturersPage`, clearing of stale rollback banners/`lastApplyResult` upon subsequent actions, and exclusion of disabled allow rules (`allowed=true, enabled=false`) from `selectedAllowedBrandIds`.

---

## 10. Post-Final-Edit Verification Matrix

All checks below ran cleanly **after** the final code/test edits, with zero failures and zero skipped/ignored cases:

| Check Command | Scope | Result |
|---|---|---|
| `cargo fmt --check` | Full Rust workspace (with modified `.rs` files formatted via `rustfmt --edition 2024`) | Passed (exit `0`) |
| `cargo clippy --workspace --all-targets -- -D warnings` | All workspace crates and test targets | Passed (`0` warnings, exit `0`) |
| `cargo test --workspace` | 30 test binaries across 10 workspace crates (`rustward-app` 88, `rustward-core` 81, `rustward-enforcement` 97, `rustward-inventory` 6, `rustward-ipc` 38, `rustward-notifier` 2, `rustward-service` 27, `rustward-storage` 37, `rustward-ui-bridge` 1, `rustward-windows` 48) | **425 passed, 0 failed, 0 ignored** |
| `cargo clippy --manifest-path apps/rustward-desktop/src-tauri/Cargo.toml --all-targets -- -D warnings` | Tauri desktop host crate | Passed (`0` warnings, exit `0`) |
| `cargo test --manifest-path apps/rustward-desktop/src-tauri/Cargo.toml` | Tauri IPC & exit-authorization unit tests | **5 passed, 0 failed, 0 ignored** |
| `npm run typecheck` (`apps/rustward-desktop`) | `tsc -b --noEmit` | Passed (exit `0`) |
| `npx tsc -p tsconfig.integration.json --noEmit` | TypeScript check including integration suite | Passed (exit `0`) |
| `npm run build` (`apps/rustward-desktop`) | Production Vite bundle (`dist/`) | Passed (exit `0`) |
| `npm test -- --run` (`apps/rustward-desktop`) | 11 Vitest unit/UI test files (`v12.test.tsx` 11, `v11.test.tsx` 11, `pages.test.tsx` 34, etc.) | **111 passed, 0 failed, 0 skipped** |
| `vitest run --config vitest.integration.config.ts` | Live `stdio_backend.exe` (`rustward-ui-bridge`) + SQLite UI integration tests | **17 passed, 0 failed, 0 skipped** |

*(Note: Running `cargo fmt --check` inside the untouched `apps/rustward-desktop/src-tauri` standalone manifest reports pre-existing formatting differences in `apps/rustward-desktop/src-tauri/src/main.rs`, which was intentionally left unmodified.)*

---

## 11. Remaining Boundaries Outside This Source-Code Phase

- Live Windows GPO commits (`GpoWriter`), `gpupdate`, `pnputil`/SetupAPI live driver installation, and physical USB plug/unplug tests in `D:\Windows10VM\Windows 10 x64.vmx` were intentionally **not** run during this source-code-only remediation task.
- Physical TÜBİTAK SIR Secure Flash and ASELSAN USB hardware remain awaiting live PnP capture on Windows before any candidate identifiers can be promoted to `LabVerified` rules.

---

## 12. Engineering Verdict

**PASS — SOURCE-CODE REMEDIATION COMPLETE AND VERIFIED**

All identified brand-matching, GPO plan generation, catalog upgrade, startup hydration, and frontend stale-state defects are remediated and verified across the workspace, Tauri host, UI unit suites, and SQLite-backed real-backend integration suites, while strictly preserving `v1.1.0` (`af54af1a23d68e4f131739ba82bbdab04879d56`) and prior V1.2.1/V1.2.2 uncommitted work.
