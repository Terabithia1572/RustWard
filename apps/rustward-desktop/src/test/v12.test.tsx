import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Api } from "../api/client";
import type { ManufacturerView, Request } from "../api/types";
import { App, type PageId } from "../App";
import { I18nProvider } from "../i18n";
import { ApiProvider, AuthProvider } from "../lib/hooks";
import { DeviceWatchProvider } from "../lib/watch";
import { ManufacturersPage } from "../pages/Manufacturers";
import { deniedKingston, device, fakeBackend, observation, type FakeState } from "./fakeBackend";
import { resolveRepoPath } from "./stdioBackend";

function renderApp(page: PageId, init?: Partial<FakeState>) {
  const { backend, state } = fakeBackend(init);
  const api = new Api(backend);
  const user = userEvent.setup();
  render(<App api={api} initialPage={page} />);
  return { user, state };
}

function recorded(calls: Request[], type: Request["type"]) {
  return calls.filter((c) => c.type === type);
}

const SIR_BRAND: ManufacturerView = {
  id: "tubitak-sir-secure-flash",
  display_name: "TÜBİTAK SIR Secure Flash",
  aliases: ["TÜBİTAK SIR"],
  identifiers: [],
  candidate_identifiers: [
    {
      value: "SCSI\\Disk_gisa____",
      category: "hardware_id",
      verification: "unverified",
      source: "Verbatim candidate",
      generic_or_unusable: false,
      promoted: false,
      live_matched_instance_id: null,
      note: "Donanım doğrulaması olmadan aktif kurala eklenmez.",
    },
    {
      value: "USBSTOR\\Gen Disk",
      category: "generic_storage_id",
      verification: "unverified",
      source: "Generic USBSTOR ID",
      generic_or_unusable: true,
      promoted: false,
      live_matched_instance_id: null,
      note: "Genel kimlik — aktif kurala alınmaz.",
    },
  ],
  notes: "Fiziksel TÜBİTAK SIR doğrulanana kadar adaylar tutulur.",
  allowed: false,
  enabled: false,
  denied: false,
  enforceable: false,
  issues: [],
};

const ASELSAN_BRAND: ManufacturerView = {
  id: "aselsan",
  display_name: "ASELSAN",
  aliases: ["ASELSAN USB"],
  identifiers: [],
  candidate_identifiers: [],
  notes: "Doğrulama bekliyor; sahte VID/PID içermez.",
  allowed: true,
  enabled: true,
  denied: false,
  enforceable: false,
  issues: [],
};

describe("V1.2 Manufacturer Enforcement Mode, Candidates, Telemetry & Rollback", () => {
  it("switches enforcement mode to default_deny and displays authoritative status", async () => {
    const { user, state } = renderApp("manufacturers");
    const banner = await screen.findByTestId("enforcement-mode-banner");
    expect(banner).toHaveTextContent("Varsayılan İzinli (Kara Liste)");
    expect(banner).toHaveTextContent("Windows ilkesi doğrulandı");

    await user.click(within(banner).getByRole("button", { name: "Varsayılan Reddet Moduna Geç" }));
    await waitFor(() => expect(recorded(state.calls, "set_enforcement_mode").length).toBe(1));
    expect(recorded(state.calls, "set_enforcement_mode")[0]).toMatchObject({
      mode: "default_deny",
      apply_to_windows: true,
    });
    await waitFor(() =>
      expect(screen.getByTestId("enforcement-mode-banner")).toHaveTextContent("Varsayılan Reddet / İzin Listesi"),
    );
  });

  it("shows TÜBİTAK SIR verbatim candidates, ASELSAN empty state, and live telemetry, and supports lab verification", async () => {
    const { user, state } = renderApp("manufacturers", {
      manufacturers: [SIR_BRAND, ASELSAN_BRAND],
      devices: [
        device({
          device_key: "k-sir-live",
          display_id: "USBSTOR\\DISK&VEN_TUBITAK\\SIR_01",
          friendly_name: "TÜBİTAK SIR Test USB",
          matched_brand: "tubitak-sir-secure-flash",
          drive_letters: ["E:"],
          bus_type: "USB",
          problem_code: 28,
          hardware_ids: ["USBSTOR\\DiskTUBITAK_SIR"],
          present: true,
        }),
      ],
    });

    await screen.findByText("TÜBİTAK SIR Secure Flash");
    const sirCandidates = screen.getByTestId("candidates-tubitak-sir-secure-flash");
    expect(sirCandidates).toHaveTextContent("SCSI\\Disk_gisa____");
    expect(sirCandidates).toHaveTextContent("Aday (eklenmedi)");
    expect(sirCandidates).toHaveTextContent("USBSTOR\\Gen Disk");
    expect(sirCandidates).toHaveTextContent("Genel kimlik");

    const aselsanCandidates = screen.getByTestId("candidates-aselsan");
    expect(aselsanCandidates).toHaveTextContent("Henüz doğrulanmış veya aday donanım kimliği yok");

    const telemetry = screen.getByTestId("telemetry-tubitak-sir-secure-flash");
    expect(telemetry).toHaveTextContent("Sürücü: E:");
    expect(telemetry).toHaveTextContent("Veri Yolu: USB");
    expect(telemetry).toHaveTextContent("Sorun kodu 28");

    // Verify ASELSAN hardware ID via modal
    const verifyButtons = screen.getAllByRole("button", { name: "Laboratuvar Doğrulaması Ekle" });
    await user.click(verifyButtons[1]!);
    const dialog = await screen.findByRole("dialog", { name: "Üretici Donanım Kimliğini Doğrula" });
    await user.type(within(dialog).getByLabelText("Gözlemlenen Donanım Kimliği"), "USB\\VID_ABCD&PID_1234");
    await user.type(within(dialog).getByLabelText("Doğrulama Kaynağı"), "VM lab test");
    await user.click(within(dialog).getByRole("button", { name: "Doğrula ve Kaydet" }));

    await waitFor(() => expect(recorded(state.calls, "verify_brand_hardware_id").length).toBe(1));
    expect(recorded(state.calls, "verify_brand_hardware_id")[0]).toMatchObject({
      brand_id: "aselsan",
      hardware_id: "USB\\VID_ABCD&PID_1234",
      source: "VM lab test",
    });
  });

  it("shows unverified brand warnings in bulk preview and displays rollback alert on GPO verification failure", async () => {
    const { user, state } = renderApp("manufacturers", {
      manufacturers: [ASELSAN_BRAND],
      rollbackOnNextApply: true,
    });

    await screen.findAllByText("ASELSAN");
    const bulkActions = screen.getByTestId("bulk-manufacturer-actions");
    await user.click(within(bulkActions).getByRole("button", { name: "Seçilenlere İzin Ver, Kalanı Reddet" }));

    const previewModal = await screen.findByTestId("bulk-preview-modal");
    expect(previewModal).toHaveTextContent("ASELSAN");
    expect(previewModal).toHaveTextContent("donanım doğrulaması eksik");

    await user.click(screen.getByRole("button", { name: "Toplu Değişikliği Uygula" }));
    await waitFor(() => expect(recorded(state.calls, "apply_bulk_manufacturers").length).toBe(1));

    const rollbackBanner = await screen.findByTestId("policy-rollback-banner");
    expect(rollbackBanner).toHaveTextContent("otomatik geri yüklendi");
    expect(rollbackBanner).toHaveTextContent("Simulated GPO readback mismatch");
  });

  it("displays drive letters, bus type, system disk badge on Devices and authoritative mode on Dashboard", async () => {
    const { user } = renderApp("devices", {
      devices: [
        device({
          device_key: "k-sys",
          display_id: "SCSI\\DISK&VEN_NVME\\0",
          friendly_name: "System NVMe",
          category: "system_or_non_usb_storage",
          is_system_disk: true,
          drive_letters: ["C:"],
          bus_type: "NVMe",
        }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: "Tümü" }));
    expect(await screen.findByText("Sistem Diski (Korunuyor)")).toBeInTheDocument();
    expect(screen.getByText("Sürücü: C:")).toBeInTheDocument();
    expect(screen.getByText("Veri Yolu: NVMe")).toBeInTheDocument();

    cleanup();
    renderApp("dashboard", { enforcementMode: "default_deny", authoritativeStatus: "verified_in_windows" });
    const panel = await screen.findByTestId("protection-panel");
    expect(panel).toHaveTextContent("Varsayılan Reddet / İzin Listesi");
    expect(panel).toHaveTextContent("Windows ilkesi doğrulandı");
  });

  it("keeps retroactive=true across mode switch and allowlist selection and renders 5-stage verification breakdown", async () => {
    const { user, state } = renderApp("manufacturers");
    await screen.findByTestId("enforcement-mode-banner");

    // Switching enforcement mode must preserve retroactive=true by default (never silently force false).
    const banner = await screen.findByTestId("enforcement-mode-banner");
    await user.click(within(banner).getByRole("button", { name: "Varsayılan Reddet Moduna Geç" }));
    await waitFor(() => expect(recorded(state.calls, "set_enforcement_mode").length).toBe(1));
    expect(recorded(state.calls, "set_enforcement_mode")[0]).toMatchObject({
      mode: "default_deny",
      apply_to_windows: true,
      retroactive: true,
    });
    expect(state.retroactive).toBe(true);

    // Selecting allowlist and applying must also preserve retroactive=true.
    await user.click(screen.getByRole("button", { name: "İzin Listesini Uygula" }));
    await waitFor(() => expect(recorded(state.calls, "apply_allowlist_selection").length).toBe(1));
    expect(recorded(state.calls, "apply_allowlist_selection")[0]).toMatchObject({
      default_deny_mode: true,
      apply_to_windows: true,
      retroactive: true,
    });
    expect(state.retroactive).toBe(true);

    // Honest 5-stage verification strip on Dashboard must display partial status without verified green claim.
    cleanup();
    renderApp("dashboard", {
      dashboardOverrides: {
        protection_category: "protection_partial",
        protection_verified: false,
        not_validated_banner: "Kısmi doğrulama: 1 cihaz erişilebilir.",
        verification: {
          policy_planned: true,
          policy_written: true,
          policy_readback_ok: true,
          device_enforcement_verified: false,
          enforcement_partial_or_unverified: true,
          stage_code: "enforcement_partial",
          verified_denied_devices: 1,
          unverified_or_accessible_denied_devices: 1,
          summary_tr: "Kısmi doğrulama: 1 aygıt engellendi ancak 1 hedeflenen aygıt erişilebilir.",
          summary_en: "Partial verification: 1 device denied while 1 target device remains accessible.",
        },
      },
    });
    const stages = await screen.findByTestId("verification-stages");
    expect(stages).toHaveAttribute("data-stage", "enforcement_partial");
    expect(stages).toHaveTextContent("1. Politika Planlandı");
    expect(stages).toHaveTextContent("3. Geri Okundu");
    expect(stages).toHaveTextContent("4. Aygıt Kısıtı Doğrulandı");
    expect(stages).toHaveTextContent("5. Kısmi / Doğrulanmadı");
    expect(stages).toHaveTextContent("Doğrulanan: 1 · Doğrulanmamış / Erişilebilir: 1");
    expect(screen.getByTestId("not-validated-banner")).toBeInTheDocument();
  });

  it("renders external_denial_observed honestly without claiming verified RustWard protection or simulation", async () => {
    renderApp("dashboard", {
      observation: observation([deniedKingston()], {
        policy_key_present: true,
        windows_restrictions_configured: true,
      }),
      dashboardOverrides: {
        protection_category: "external_denial_observed",
        protection_verified: false,
        enforcement_state: "enforced",
        not_validated_banner:
          "Harici Windows engeli gözlendi; RustWard GPO kuralları etkin olmadığından doğrulama verilmedi.",
        verification: {
          policy_planned: false,
          policy_written: false,
          policy_readback_ok: false,
          device_enforcement_verified: false,
          enforcement_partial_or_unverified: false,
          external_denial_observed: true,
          stage_code: "external_denial_observed",
          verified_denied_devices: 0,
          unverified_or_accessible_denied_devices: 0,
          summary_tr: "Harici Windows engeli gözlendi; RustWard GPO politikası etkin değil.",
          summary_en: "External Windows denial observed; RustWard GPO policy is inactive.",
        },
      },
    });

    const catCard = await screen.findByTestId("protection-category");
    expect(catCard).toHaveAttribute("data-category", "external_denial_observed");
    expect(catCard).toHaveTextContent("Harici Windows Engeli Gözlendi (RustWard Politikası Etkin Değil)");
    expect(screen.queryByTestId("not-activated-warning")).not.toBeInTheDocument();
    const banner = screen.getByTestId("partial-protection-banner");
    expect(banner).toHaveTextContent("Harici Windows Engeli Gözlendi (RustWard Politikası Etkin Değil)");
    expect(screen.getByTestId("verify-stage-externalDenial")).toBeInTheDocument();
    expect(screen.getByTestId("protection-panel")).toHaveAttribute("data-state", "denial_observed");
    expect(screen.queryByText("WINDOWS ENGELİ DOĞRULANDI")).not.toBeInTheDocument();
    expect(screen.getByText("ERİŞİM DOĞRULANAMADI")).toBeInTheDocument();
  });

  it("renders policy_applied_no_target banner with specific targetless GPO message", async () => {
    renderApp("dashboard", {
      dashboardOverrides: {
        protection_category: "policy_applied_no_target",
        protection_verified: false,
        enforcement_state: "enforced",
        not_validated_banner: "GPO yazıldı; bağlı hedef cihaz bulunmuyor.",
      },
    });

    const catCard = await screen.findByTestId("protection-category");
    expect(catCard).toHaveAttribute("data-category", "policy_applied_no_target");
    const banner = screen.getByTestId("partial-protection-banner");
    expect(banner).toHaveTextContent("GPO Politikası Uygulandı (Hedef Cihaz Bağlı Değil)");
    expect(banner).not.toHaveTextContent("Kısmi Uygulama / Senkronizasyon Bekliyor");
  });

  it("resolves repository-relative paths independently of caller CWD", () => {
    const origCwd = process.cwd();
    try {
      const resolvedFromDesktop = resolveRepoPath("tests/fixtures/policy-capture-synthetic.json");
      expect(existsSync(resolvedFromDesktop)).toBe(true);

      process.chdir(resolve(origCwd, "../.."));
      const resolvedFromRoot = resolveRepoPath("tests/fixtures/policy-capture-synthetic.json");
      expect(existsSync(resolvedFromRoot)).toBe(true);
    } finally {
      process.chdir(origCwd);
    }
  });

  it("refreshes ManufacturersPage automatically on useDeviceEpoch without manual page reload", async () => {
    const { backend, state } = fakeBackend({
      observation: observation([]),
    });
    const api = new Api(backend);

    render(
      <ApiProvider api={api}>
        <AuthProvider auth={null}>
          <DeviceWatchProvider pollMs={20}>
            <I18nProvider lang="tr">
              <ManufacturersPage />
            </I18nProvider>
          </DeviceWatchProvider>
        </AuthProvider>
      </ApiProvider>,
    );

    await screen.findByTestId("enforcement-mode-banner");
    const initialListCalls = recorded(state.calls, "list_manufacturers").length;
    const initialPlanCalls = recorded(state.calls, "get_compound_policy_plan").length;
    const initialDevCalls = recorded(state.calls, "list_devices").length;

    // Simulate a live Windows PnP arrival updating the backend observation signature
    state.observation = observation([deniedKingston()]);

    await waitFor(() => {
      expect(recorded(state.calls, "list_manufacturers").length).toBeGreaterThan(initialListCalls);
      expect(recorded(state.calls, "get_compound_policy_plan").length).toBeGreaterThan(initialPlanCalls);
      expect(recorded(state.calls, "list_devices").length).toBeGreaterThan(initialDevCalls);
    });
  });

  it("clears stale lastApplyResult rollback state after subsequent manufacturer toggle and reads live authoritative_status", async () => {
    const { user, state } = renderApp("manufacturers", {
      manufacturers: [ASELSAN_BRAND],
      rollbackOnNextApply: true,
    });

    await screen.findAllByText("ASELSAN");
    const bulkActions = screen.getByTestId("bulk-manufacturer-actions");
    await user.click(
      within(bulkActions).getByRole("button", { name: "Seçilenlere İzin Ver, Kalanı Reddet" }),
    );
    await screen.findByTestId("bulk-preview-modal");
    await user.click(screen.getByRole("button", { name: "Toplu Değişikliği Uygula" }));

    const rollbackBanner = await screen.findByTestId("policy-rollback-banner");
    expect(rollbackBanner).toBeInTheDocument();
    expect(screen.getByTestId("enforcement-mode-banner")).toHaveTextContent("Geri alma gerekti");

    // Backend transitions cleanly on next operator edit (status updates to pending_changes)
    state.authoritativeStatus = "pending_changes";
    const allowSwitch = screen.getByRole("switch", { name: /ASELSAN/i, checked: false });
    await user.click(allowSwitch);

    await waitFor(() => {
      expect(screen.queryByTestId("policy-rollback-banner")).not.toBeInTheDocument();
      expect(screen.getByTestId("enforcement-mode-banner")).toHaveTextContent("Bekleyen değişiklikler var");
    });
  });

  it("excludes disabled allow rules (allowed=true, enabled=false) from selectedAllowedBrandIds", async () => {
    const disabledBrand: ManufacturerView = {
      ...ASELSAN_BRAND,
      id: "disabled-brand",
      display_name: "Disabled Brand",
      allowed: true,
      enabled: false,
      denied: false,
      enforceable: true,
    };
    const activeBrand: ManufacturerView = {
      ...ASELSAN_BRAND,
      id: "active-brand",
      display_name: "Active Brand",
      allowed: true,
      enabled: true,
      denied: false,
      enforceable: true,
    };

    const { user, state } = renderApp("manufacturers", {
      manufacturers: [disabledBrand, activeBrand],
    });

    await screen.findAllByText("Active Brand");
    const bulkActions = screen.getByTestId("bulk-manufacturer-actions");
    await user.click(within(bulkActions).getByRole("button", { name: "İzin Listesini Uygula" }));

    await waitFor(() => expect(recorded(state.calls, "apply_allowlist_selection").length).toBe(1));
    const applyCall = recorded(state.calls, "apply_allowlist_selection")[0];
    if (!applyCall || applyCall.type !== "apply_allowlist_selection") {
      throw new Error("unexpected request");
    }
    expect(applyCall.allowed_brand_ids).toEqual(["active-brand"]);
    expect(applyCall.allowed_brand_ids).not.toContain("disabled-brand");
  });
});
