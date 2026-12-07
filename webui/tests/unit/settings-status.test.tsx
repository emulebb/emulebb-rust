import { act, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../src/app";
import { RestClient, type NatStatus } from "../../src/api";
import { createAppearance } from "../../src/appearance";
import { settingsFixture, settingsSurfaceFixture } from "../fixtures/settings";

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
