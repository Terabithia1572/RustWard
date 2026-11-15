import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { DeviceAccessState, ObservedDevice } from "../api/types";
import { AccessLine } from "../components/WindowsObservation";
import { I18nProvider } from "../i18n";

function line(states: DeviceAccessState[] | undefined, lang: "tr" | "en" = "tr") {
  const o = { access_states: states } as unknown as ObservedDevice;
  return render(
    <I18nProvider lang={lang}>
      <AccessLine o={o} />
    </I18nProvider>,
  );
}

describe("device access states", () => {
  it("an installation denial is shown as such and read/write stay untested", () => {
    line(["detected", "installation_denied_by_windows", "inaccessible", "read_not_tested", "write_not_tested"]);
    const el = screen.getByTestId("access-states");
    expect(el).toHaveTextContent("Kurulumu Windows tarafından reddedildi");
    expect(el).toHaveTextContent("okuma/yazma test edilmedi");
  });

  it("a driver failure without a matching rule is never called a RustWard block", () => {
    line(["detected", "driver_failed_other_reason", "inaccessible", "read_not_tested", "write_not_tested"], "en");
    const el = screen.getByTestId("access-states");
    expect(el).toHaveTextContent("Driver not working for another reason (not a RustWard block)");
    expect(el).not.toHaveTextContent("denied by Windows");
  });

  it("a working device is not described as tested", () => {
    line(["detected", "installation_allowed", "accessible_untested", "read_not_tested", "write_not_tested"], "en");
    const el = screen.getByTestId("access-states");
    expect(el).toHaveTextContent("Disk driver running");
    expect(el).toHaveTextContent("read/write not tested");
  });

  it("renders nothing for a service that reports no access states", () => {
    line(undefined);
    expect(screen.queryByTestId("access-states")).not.toBeInTheDocument();
  });
});
