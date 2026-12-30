import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../src/app";
import { RestClient, RestError, type NatStatus, type SettingsSnapshot } from "../../src/api";
import { createAppearance } from "../../src/appearance";
import { applySettingsFixture, settingsFixture, settingsSurfaceFixture } from "../fixtures/settings";

afterEach(() => {
  window.history.replaceState(null, "", "/");
  window.sessionStorage.clear();
  vi.unstubAllGlobals();
});

function mount(options: { nat?: Promise<NatStatus>; editorError?: Error; vpnError?: Error } = {}) {
  const media = { matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() } as unknown as MediaQueryList;
  vi.stubGlobal("matchMedia", () => media);
  window.history.replaceState(null, "", "/settings");
  window.sessionStorage.setItem("emulebb.webui.apiKey", "test-key");

  const values: Record<string, unknown> = {
    app: { version: "test" },
    capabilities: {},
    "snapshot?limit=500": {},
    "logs?limit=300": [],
    "settings/surface": settingsSurfaceFixture,
    network: { binding: { activeInterfaceName: "fixture0" } },
    nat: { enabled: false },
    "vpn-guard": { enabled: false },
    "ip-filter": { configured: true, reloadable: true, rangeCount: 7, level: 120 }
  };
  const read = vi.spyOn(RestClient.prototype, "get").mockImplementation(async <T,>(path: string) => {
    if (path === "vpn-guard" && options.vpnError) throw options.vpnError;
    if (path === "nat" && options.nat) return await options.nat as T;
    if (!(path in values)) throw new Error(`Unexpected GET ${path}`);
    return values[path] as T;
  });
  const readPage = vi.spyOn(RestClient.prototype, "getPage").mockResolvedValue({
    data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
  });
  const readSettings = vi.spyOn(RestClient.prototype, "getSettings").mockImplementation(async () => {
    if (options.editorError) throw options.editorError;
    return settingsFixture();
  });
  const actionValues: Record<string, unknown> = {
    "nat/operations/refresh": { enabled: true, gatewayDiscovered: true },
    "vpn-guard/operations/probe": { enabled: true, egressVerified: true, publicIp: "198.51.100.9" },
    "ip-filter/operations/reload": { configured: true, reloadable: true, rangeCount: 42, level: 120 }
  };
  const post = vi.spyOn(RestClient.prototype, "post").mockImplementation(async <T,>(path: string) => {
    if (!(path in actionValues)) throw new Error(`Unexpected POST ${path}`);
    return actionValues[path] as T;
  });
  render(<App appearance={createAppearance(document.documentElement, () => window.sessionStorage, media)} />);
  return { read, readPage, readSettings, post };
}

const metric = (label: string) => screen.getByText(label, { exact: true, selector: ".metric .text-secondary" }).parentElement;
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

describe("Settings status ownership", () => {
  it("keeps the editor and sibling cards usable when a status read fails", async () => {
    mount({ vpnError: new Error("VPN status unavailable") });
    expect(await screen.findByLabelText("Nickname", { exact: true })).toBeInTheDocument();
    expect(await screen.findByText("VPN status unavailable")).toBeInTheDocument();
    expect(metric("Guard")).toHaveTextContent("Unknown");
    expect(metric("Interface")).toHaveTextContent("fixture0");
    expect(metric("Ranges")).toHaveTextContent("7");
    click("Probe VPN Guard");
    expect(await screen.findByText("Verified 198.51.100.9")).toBeInTheDocument();
    expect(screen.queryByText("VPN status unavailable")).not.toBeInTheDocument();
  });

  it("shows loaded cards even when the editor could not load", async () => {
    mount({ editorError: new Error("Settings revision unavailable") });
    expect(await screen.findByText("Settings revision unavailable")).toBeInTheDocument();
    expect(await screen.findByText("fixture0")).toBeInTheDocument();
    expect(screen.queryByLabelText("Nickname", { exact: true })).not.toBeInTheDocument();
    click("Reload IP filter");
    expect(await screen.findByText("42")).toBeInTheDocument();
  });

  it("keeps conflicted edits and focus until discard, then clears the document warning after save", async () => {
    const { readSettings } = mount();
    const prompt = vi.fn(() => false);
    vi.stubGlobal("confirm", prompt);
    const mayUnload = () => window.dispatchEvent(new Event("beforeunload", { cancelable: true }));
    const patch = vi.spyOn(RestClient.prototype, "patchSettings")
      .mockRejectedValueOnce(new RestError("Settings changed.", 409, "SETTINGS_CONFLICT"))
      .mockImplementation(async (edit) => applySettingsFixture(settingsFixture(), edit));
    const nickname = await screen.findByLabelText("Nickname", { exact: true });
    expect(mayUnload()).toBe(true);
    fireEvent.click(screen.getByLabelText("Use default for Nickname"));
    nickname.focus();
    fireEvent.input(nickname, { target: { value: "Private draft" } });
    click("Save");
    await screen.findByText(/Your edits are kept/);
    expect(mayUnload()).toBe(false);
    click("Open NAT");
    expect(document.activeElement).toHaveAttribute("data-settings-section", "nat");
    expect(prompt).not.toHaveBeenCalled();
    click("Open Logs");
    await waitFor(() => expect(nickname).toHaveFocus());
    expect(prompt).toHaveBeenCalledOnce();
    expect(window.location.pathname).toBe("/settings");
    expect(nickname).toHaveValue("Private draft");
    expect(readSettings).toHaveBeenCalledOnce();
    expect(mayUnload()).toBe(false);
    click("Discard and reload");
    await waitFor(() => expect(nickname).toHaveValue("https://emulebb.org"));
    expect(mayUnload()).toBe(true);
    fireEvent.click(screen.getByLabelText("Use default for Nickname"));
    fireEvent.input(nickname, { target: { value: "Saved" } });
    expect(mayUnload()).toBe(false);
    click("Save");
    await screen.findByText("Settings saved");
    expect(mayUnload()).toBe(true);
    expect(patch).toHaveBeenCalledTimes(2);
    click("Open Logs");
    expect(prompt).toHaveBeenCalledOnce();
    expect(window.location.pathname).toBe("/logs");
  });

  it.each(["clean", "dirty", "conflicted"])("handles a delayed read on re-entry with a %s editor", async (state) => {
    const { readSettings } = mount();
    const patch = vi.spyOn(RestClient.prototype, "patchSettings")
      .mockRejectedValue(new RestError("Settings changed.", 409, "SETTINGS_CONFLICT"));
    const incoming = applySettingsFixture(settingsFixture(), {
      expectedRevision: "9007199254740993", set: { network: { nickname: "Remote value" }, storage: { tempDirectory: "remote-temp" } }
    });
    await screen.findByLabelText("Nickname", { exact: true });
    window.history.pushState(null, "", "/logs");
    fireEvent.popState(window);
    let release!: (value: SettingsSnapshot) => void;
    const delayed = new Promise<SettingsSnapshot>((resolve) => { release = resolve; });
    readSettings.mockReturnValueOnce(delayed);
    window.history.pushState(null, "", "/settings");
    fireEvent.popState(window);
    await waitFor(() => expect(readSettings).toHaveBeenCalledTimes(2));
    const nickname = screen.getByLabelText("Nickname", { exact: true });
    if (state !== "clean") {
      fireEvent.click(screen.getByLabelText("Use default for Nickname"));
      fireEvent.input(nickname, { target: { value: "Local draft" } });
    }
    if (state === "conflicted") {
      click("Save");
      await screen.findByText(/Your edits are kept/);
    }
    await act(async () => { release(incoming); await delayed; });
    if (state === "clean") {
      expect(nickname).toHaveValue("Remote value");
      expect(patch).not.toHaveBeenCalled();
      return;
    }
    expect(nickname).toHaveValue("Local draft");
    if (state === "dirty") click("Save");
    expect(await screen.findByText(/Your edits are kept/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(patch).toHaveBeenCalledExactlyOnceWith({
      expectedRevision: "9007199254740993", set: { network: { nickname: "Local draft" } }
    }, expect.any(AbortSignal));
    expect(readSettings).toHaveBeenCalledTimes(2);
    readSettings.mockResolvedValueOnce(incoming);
    click("Discard and reload");
    await screen.findByDisplayValue("Remote value");
    expect(screen.queryByText(/Your edits are kept/)).toBeNull();
    expect(patch).toHaveBeenCalledTimes(1);
  });

  it("applies only the action's card and ignores an older GET without replacing a dirty draft", async () => {
    let resolveNat!: (status: NatStatus) => void;
    const { read, readPage, readSettings, post } = mount({
      nat: new Promise<NatStatus>((resolve) => { resolveNat = resolve; })
    });
    const nickname = await screen.findByLabelText("Nickname", { exact: true });
    expect(await screen.findByText("fixture0")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Use default for Nickname"));
    fireEvent.input(nickname, { target: { value: "unsaved nickname" } });
    const readsBeforeActions = read.mock.calls.length;
    const pageReadsBeforeActions = readPage.mock.calls.length;
    const natSignal = read.mock.calls.find(([path]) => path === "nat")?.[1];
    expect(natSignal).toBeInstanceOf(AbortSignal);

    click("Refresh NAT");
    expect(await screen.findByText("NAT refresh completed")).toBeInTheDocument();
    expect(metric("NAT")).toHaveTextContent("Enabled");
    expect(metric("Guard")).toHaveTextContent("Off");
    expect(metric("Ranges")).toHaveTextContent("7");
    await act(async () => { resolveNat({ enabled: false, gatewayDiscovered: false }); });
    expect(metric("NAT")).toHaveTextContent("Enabled");

    click("Probe VPN Guard");
    expect(await screen.findByText("Verified 198.51.100.9")).toBeInTheDocument();
    expect(metric("NAT")).toHaveTextContent("Enabled");
    expect(metric("Ranges")).toHaveTextContent("7");
    click("Reload IP filter");
    expect(await screen.findByText("42")).toBeInTheDocument();
    expect(metric("NAT")).toHaveTextContent("Enabled");
    expect(metric("Egress")).toHaveTextContent("Verified 198.51.100.9");
    expect(nickname).toHaveValue("unsaved nickname");
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
    expect(readSettings).toHaveBeenCalledTimes(1);
    expect(read).toHaveBeenCalledTimes(readsBeforeActions);
    expect(readPage).toHaveBeenCalledTimes(pageReadsBeforeActions);
    expect(post.mock.calls).toEqual([
      ["nat/operations/refresh", undefined, natSignal],
      ["vpn-guard/operations/probe", undefined, natSignal],
      ["ip-filter/operations/reload", undefined, natSignal]
    ]);
  });
});
