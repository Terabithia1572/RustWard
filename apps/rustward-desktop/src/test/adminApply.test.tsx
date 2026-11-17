/**
 * Regression tests for the administrator approval button
 * ("Yönetici Olarak Onayla ve Windows'a Uygula").
 *
 * Defect in 1.1.1: when the service refused the request, the dialog stayed
 * open and the only message was rendered behind the modal layer, labelled
 * "service not reachable". The click looked as if it did nothing.
 *
 * These tests run against a fake backend. They prove the user-interface
 * workflow, not that Windows enforces anything.
 */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { Api, ApiError } from "../api/client";
import type { Backend } from "../api/client";
import { App } from "../App";
import { fakeBackend, type FakeState } from "./fakeBackend";

const OPEN = { tr: "Windows'a Uygula", en: "Apply to Windows" };
const CONFIRM = {
  tr: "Yönetici Olarak Onayla ve Windows'a Uygula",
  en: "Authorize & Apply to Windows",
};

type Failure = { code: string; message: string; message_tr?: string };

type Blocker = { tr: string; en: string };

function setup(
  opts: { lang?: "tr" | "en"; fail?: Failure; hang?: boolean; init?: Partial<FakeState>; planBlocker?: Blocker; page?: "manufacturers" | "settings" } = {},
) {
  const lang = opts.lang ?? "tr";
  const init: Partial<FakeState> | undefined =
    lang === "en"
      ? {
          settings: { theme: "light", language: "en", notifications_enabled: true, audit_retention_days: 365, inventory_refresh_seconds: 30 },
          ...opts.init,
        }
      : opts.init;
  const { backend, state } = fakeBackend(init);
  let release: (() => void) | null = null;
  const wrapped: Backend = {
    call(request) {
      if (request.type === "apply_compound_policy") {
        state.calls.push(request);
        if (opts.fail) return Promise.reject(opts.fail);
        if (opts.hang) {
          return new Promise((resolve, reject) => {
            release = () => backend.call(request).then(resolve, reject);
          });
        }
        state.calls.pop();
      }
      if (request.type === "get_compound_policy_plan" && opts.planBlocker) {
        const blocker = opts.planBlocker;
        return backend.call(request).then((r) => {
          const body = r as unknown as { type: string; data: Record<string, unknown> };
          return { ...body, data: { ...body.data, can_apply: false, blocker_reason: blocker } } as unknown as typeof r;
        });
      }
      return backend.call(request);
    },
  };
  const user = userEvent.setup();
  render(<App api={new Api(wrapped)} initialPage={opts.page ?? "manufacturers"} />);
  return { user, state, lang, release: () => release?.() };
}

async function openDialogAndConfirm(user: ReturnType<typeof userEvent.setup>, lang: "tr" | "en") {
  await screen.findByTestId("windows-policy-plan-section");
  await user.click(await screen.findByRole("button", { name: OPEN[lang] }));
  const dialog = await screen.findByRole("dialog");
  await user.click(within(dialog).getByRole("button", { name: CONFIRM[lang] }));
  return dialog;
}

const applyCalls = (state: FakeState) => state.calls.filter((c) => c.type === "apply_compound_policy");

beforeEach(() => window.localStorage.clear());

describe("administrator approval button", () => {
  it("calls the click handler and sends exactly one typed request", async () => {
    const { user, state, lang } = setup();
    await openDialogAndConfirm(user, lang);
    await waitFor(() => expect(applyCalls(state).length).toBe(1));
    expect(applyCalls(state)[0]).toMatchObject({ type: "apply_compound_policy", retroactive: true });
    expect(typeof (applyCalls(state)[0] as { expected_policy_version: unknown }).expected_policy_version).toBe("number");
  });

  it("success: closes the dialog and says applied and verified", async () => {
    const { user, state, lang } = setup();
    await openDialogAndConfirm(user, lang);
    await waitFor(() => expect(applyCalls(state).length).toBe(1));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(await screen.findByText(/Windows politikası başarıyla uygulandı/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("while waiting: shows 'request sent', disables the button and cannot be sent twice", async () => {
    const { user, state, lang, release } = setup({ hang: true });
    const dialog = await openDialogAndConfirm(user, lang);
    expect(await within(dialog).findByTestId("apply-submitting")).toHaveTextContent("İstek hizmete gönderildi");
    const confirm = within(dialog).getByRole("button", { name: CONFIRM.tr });
    expect(confirm).toBeDisabled();
    await user.click(confirm);
    expect(applyCalls(state).length).toBe(1);
    release();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  const refusals: { name: string; fail: Failure; tr: string[]; en: string[] }[] = [
    {
      name: "feature disabled by the security gate",
      fail: {
        code: "feature_disabled",
        message: "Windows was not changed. Automatic application is locked in this version for security reasons (open security finding S-7).",
        message_tr: "Windows değiştirilmedi. Otomatik uygulama bu sürümde güvenlik nedeniyle kilitlidir (açık güvenlik bulgusu S-7).",
      },
      tr: ["Güvenlik kapısı isteği reddetti", "Windows değiştirilmedi. Otomatik uygulama bu sürümde"],
      en: ["Refused by the security gate", "Windows was not changed. Automatic application is locked"],
    },
    {
      name: "administrator authorization denied",
      fail: { code: "unauthorized", message: "administrator privileges required", message_tr: "Yönetici yetkisi gerekir." },
      tr: ["Yönetici yetkisi gerekir."],
      en: ["administrator privileges required"],
    },
    {
      name: "service unavailable",
      fail: { code: "unavailable", message: "[service_stopped] the RustWard service is installed but not running" },
      tr: ["RustWard hizmetine ulaşılamıyor."],
      en: ["The RustWard service is not reachable."],
    },
    {
      name: "IPC failure",
      fail: { code: "timeout", message: "no answer from the service within 25 s" },
      tr: ["Zaman aşımı"],
      en: ["Timed out"],
    },
    {
      name: "policy validation failed",
      fail: { code: "validation_failed", message: "invalid hardware ID in compound deny list: X" },
      tr: ["invalid hardware ID in compound deny list"],
      en: ["invalid hardware ID in compound deny list"],
    },
    {
      name: "Windows application failed",
      fail: { code: "internal", message: "GPO compound write failed: access denied", message_tr: "Windows ilkesi yazılamadı: erişim reddedildi" },
      tr: ["İşlem hizmette başarısız oldu", "Windows ilkesi yazılamadı"],
      en: ["The operation failed in the service", "GPO compound write failed"],
    },
    {
      name: "read-back verification failed",
      fail: {
        code: "internal",
        message: "Windows was read back and does not match the plan; nothing is recorded as applied",
        message_tr: "Windows geri okundu ve planla eşleşmiyor; uygulanmış olarak kaydedilmedi",
      },
      tr: ["Windows geri okundu ve planla eşleşmiyor"],
      en: ["Windows was read back and does not match the plan"],
    },
  ];

  for (const lang of ["tr", "en"] as const) {
    for (const r of refusals) {
      it(`${r.name} [${lang}]: the result is shown inside the dialog, nothing claims success`, async () => {
        const { user, state } = setup({ lang, fail: r.fail });
        const dialog = await openDialogAndConfirm(user, lang);
        await waitFor(() => expect(applyCalls(state).length).toBe(1));
        // The dialog is still open and the message is INSIDE it.
        const result = await within(dialog).findByTestId("apply-result-error");
        const alert = within(result).getByRole("alert");
        for (const text of r[lang]) expect(alert).toHaveTextContent(text);
        expect(result).toHaveTextContent(
          lang === "tr" ? "Windows'a hiçbir şey uygulanmadı" : "Nothing was applied to Windows",
        );
        // Not hidden behind the modal layer, and not duplicated there.
        expect(screen.getAllByRole("alert").every((a) => dialog.contains(a))).toBe(true);
        // No success notice, no waiting indicator left behind, button usable again.
        expect(screen.queryByText(/başarıyla uygulandı|successfully applied/)).not.toBeInTheDocument();
        expect(within(dialog).queryByTestId("apply-submitting")).not.toBeInTheDocument();
        expect(within(dialog).getByRole("button", { name: CONFIRM[lang] })).toBeEnabled();
      });
    }
  }

  it("a gate refusal is never labelled as an unreachable service", async () => {
    const { user, lang } = setup({ fail: refusals[0]!.fail });
    const dialog = await openDialogAndConfirm(user, lang);
    const alert = await within(dialog).findByRole("alert");
    expect(alert).not.toHaveTextContent("hizmetine ulaşılamıyor");
    expect(alert).not.toHaveTextContent("yanıt vermiyor");
  });

  it("after closing a failed dialog the error stays visible on the page", async () => {
    const { user, lang } = setup({ fail: refusals[0]!.fail });
    const dialog = await openDialogAndConfirm(user, lang);
    await within(dialog).findByTestId("apply-result-error");
    await user.click(within(dialog).getByRole("button", { name: "Vazgeç" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toHaveTextContent("Güvenlik kapısı isteği reddetti");
  });

  it("an error that is not an ApiError is still shown", async () => {
    const e = new ApiError("client", "pipe closed");
    const { user, lang } = setup({ fail: { code: e.code, message: e.message } });
    const dialog = await openDialogAndConfirm(user, lang);
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("İstek hizmete iletilemedi");
  });

  it("when the service says the plan cannot be applied, the button is disabled and the reason is on the page", async () => {
    const blocker = {
      tr: "Windows değiştirilmedi. Otomatik uygulama bu sürümde güvenlik nedeniyle kilitlidir (açık güvenlik bulgusu S-7).",
      en: "Windows was not changed. Automatic application is locked in this version (open security finding S-7).",
    };
    const { state } = setup({ planBlocker: blocker });
    await screen.findByTestId("windows-policy-plan-section");
    expect(await screen.findByText(/açık güvenlik bulgusu S-7/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: OPEN.tr })).toBeDisabled();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(applyCalls(state).length).toBe(0);
  });

  it("settings: the automatic-application switch is locked and says why while the security finding is open", async () => {
    setup({
      page: "settings",
      init: {
        settings: {
          theme: "light",
          language: "tr",
          notifications_enabled: true,
          audit_retention_days: 365,
          inventory_refresh_seconds: 30,
          automatic_application_enabled: false,
          automatic_application_hold: "S-7",
        },
      },
    });
    const card = await screen.findByTestId("auto-apply-settings");
    expect(within(card).getByTestId("auto-apply-hold")).toHaveTextContent("S-7");
    expect(within(card).getByTestId("auto-apply-hold")).toHaveTextContent("gpedit.msc");
    const [master] = within(card).getAllByRole("switch");
    expect(master).toBeDisabled();
    expect(master).toHaveAttribute("aria-checked", "false");
  });

  it("settings: a switch stored on by an earlier build can be turned off and saved while the hold is in force", async () => {
    const { user, state } = setup({
      page: "settings",
      init: {
        settings: {
          theme: "light",
          language: "tr",
          notifications_enabled: true,
          audit_retention_days: 365,
          inventory_refresh_seconds: 30,
          automatic_application_enabled: true,
          automatic_application_hold: "S-7",
        },
      },
    });
    const card = await screen.findByTestId("auto-apply-settings");
    const master = within(card).getAllByRole("switch")[0]!;
    // Turning it off is allowed: it can only make RustWard do less.
    expect(master).toBeEnabled();
    expect(master).toHaveAttribute("aria-checked", "true");
    await user.click(master);
    expect(master).toHaveAttribute("aria-checked", "false");
    // Once off, the hold keeps it from being turned on again.
    expect(master).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Kaydet" }));
    await waitFor(() => expect(state.settings.automatic_application_enabled).toBe(false));
  });
});
