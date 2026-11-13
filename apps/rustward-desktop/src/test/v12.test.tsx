import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Api } from "../api/client";
import type { ManufacturerView, Request } from "../api/types";
import { App, type PageId } from "../App";
import { device, fakeBackend, type FakeState } from "./fakeBackend";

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
});
