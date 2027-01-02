import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { useState } from "preact/hooks";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RestClient, RestError, type NatStatus, type NetworkStatus, type SettingsSnapshot, type VpnGuardStatus } from "../../src/api";
import { SettingsView } from "../../src/settings";
import { parseSetting, savedSetting, setSetting } from "../../src/settingsModel";
import { applySettingsFixture, settingsFixture, settingsSurfaceFixture } from "../fixtures/settings";

afterEach(() => vi.restoreAllMocks());

function mount(initial = settingsFixture(), natStatus: NatStatus | null = null, vpnGuardStatus: VpnGuardStatus | null = null, networkStatus: NetworkStatus | null = null) {
  const client = new RestClient();
  const session = new AbortController();
  let current = initial;
  const patch = vi.spyOn(client, "patchSettings").mockImplementation(async (edit) => {
    current = applySettingsFixture(current, edit);
    return current;
  });
  const read = vi.spyOn(client, "getSettings").mockResolvedValue(initial);
  const saved = vi.fn();
  function Host() {
    const [snapshot, setSnapshot] = useState(initial);
    return <SettingsView settings={snapshot} surface={settingsSurfaceFixture}
      networkStatus={networkStatus} natStatus={natStatus} ipFilterStatus={null} vpnGuardStatus={vpnGuardStatus} focusedSection={null}
      editorReadError="" statusReadErrors={{}} refreshNat={() => undefined} probeVpnGuard={() => undefined} reloadIpFilter={() => undefined}
      client={client} sessionSignal={session.signal}
      run={async (operation) => { try { await operation(); } catch { /* Parent displays the same error. */ } }}
      onSettingsSaved={(next) => { saved(next); setSnapshot(next); }} openSection={() => undefined} />;
  }
  render(<Host />);
  return { patch, read, saved, session };
}
const useCustom = (label: string) => fireEvent.click(screen.getByLabelText(`Use default for ${label}`));
const fill = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label, { exact: true }), { target: { value } });
const save = () => fireEvent.click(screen.getByRole("button", { name: /^Save$/ }));

describe("NAT status", () => {
  it.each([
    ["100.64.0.1", "Likely carrier NAT"],
    ["100.127.255.254", "Likely carrier NAT"],
    ["100.128.0.1", "Unknown"],
    ["10.12.0.1", "Possible upstream NAT"],
    ["172.16.0.1", "Possible upstream NAT"],
    ["192.168.0.1", "Possible upstream NAT"],
    ["100.64.1.256", "Unknown"],
  ])("uses gateway WAN evidence for %s", (externalIp, expected) => {
    mount(settingsFixture(), { enabled: true, gatewayDiscovered: true, gateway: { externalIp } });
    expect(screen.getByText("Upstream NAT").parentElement).toHaveTextContent(expected);
  });

  it.each([
    ["198.51.100.2", "198.51.100.2", "Possible double NAT or different exit"],
    ["203.0.113.8", "198.51.100.2", "TCP and UDP exits differ"],
    ["203.0.113.8", "203.0.113.8", "Unknown"],
  ])("separates a translated grant from server %s and STUN %s proof", (server, stun, expected) => {
    mount(settingsFixture(), { enabled: true, gatewayDiscovered: true,
      gateway: { externalIp: "203.0.113.8" }, mappings: [{
        name: "ed2k_tcp", protocol: "tcp", localAddr: "192.168.0.8:4662", externalAddr: "203.0.113.8:14662",
        backend: "upnp", leaseKind: "finite", leaseExpiresInSecs: 60
      }] }, null, { diagnostics: {
        readiness: "ready", egress: {
          ed2kServer: { source: "ed2k_server", publicIp: server, observedAtUnixSecs: null },
          stun: { source: "stun", publicIp: stun, observedAtUnixSecs: null },
        }, ed2kServerVerdict: "high_id",
        ed2kCallbackRefreshPending: true, kadTcpVerdict: "firewalled", kadUdpVerdict: "open",
        kadRecovery: { probeGradingPaused: true, heldContacts: 4, agingPauses: 1, probesWhilePaused: 7,
          buddyCandidates: 5, unansweredBuddyCandidates: 1, buddyReasksAccepted: 32, buddyReasksFull: 2, buddyReasksClosed: 0 },
        buddyServing: { eligible: true, capacity: 8, active: 2, pending: 1, available: 5, oldestSecs: 70,
          admitted: 3, refused: 1, expired: 0, callbacks: 3, reasks: 1, dropped: 2, limited: 1, written: 3, forwardedBytes: 120,
          rendezvous: { received: 12, queued: 5, written: 4, hints: 2, punches: 2, failures: 2,
            incompatible: 2, refused: 1, unknown: 1, limited: 2, malformed: 1, expired: 1 } },
        forwardedPort: { source: "configured", status: "configured", port: null, bindConflict: false,
          lastConfirmedAtUnixSecs: null, lastChangedAtUnixSecs: null },
        endpoints: [{ role: "ed2k_peer_tcp", localAddress: "192.168.0.8:4662", advertisedPort: 14662,
          gatewayGrant: { backend: "upnp", externalAddress: "203.0.113.8:14662", leaseKind: "finite", leaseExpiresInSecs: 60 },
          inbound: { status: "unknown" } }],
      } });
    expect(screen.getByText("Granted mappings").parentElement).toHaveTextContent("1");
    expect(screen.getByText("Serving Kad Buddies").parentElement).toHaveTextContent("2 / 8");
    expect(screen.getByText("Available slots").parentElement).toHaveTextContent("5");
    expect(screen.queryByText("Buddy slot limit")).toBeNull();
    expect(screen.getByText(/stopped aging contacts/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Kad recovery"));
    expect(screen.getByText("Contacts held for recheck").parentElement).toHaveTextContent("4");
    expect(screen.getByText("Reask queue full").parentElement).toHaveTextContent("2");
    expect(screen.getByText("Buddy signals written").parentElement).toHaveTextContent("3");
    expect(screen.getByText("Buddy requests dropped").parentElement).toHaveTextContent("2 (1 rate limited)");
    expect(screen.getByText("Rendezvous forwarded").parentElement).toHaveTextContent("4 of 12 requests");
    expect(screen.getByText("Endpoint hints sent").parentElement).toHaveTextContent("2");
    expect(screen.getByText("Malformed or expired").parentElement).toHaveTextContent("2");
    expect(screen.getByText("TCP mapping").parentElement).toHaveTextContent("192.168.0.8:4662 → 203.0.113.8:14662");
    expect(screen.getByText("Lease at last check").parentElement).toHaveTextContent("60 s remaining");
    expect(screen.getByText("Peer-reported endpoint").parentElement).toHaveTextContent("Unknown");
    expect(screen.getByText("Kad TCP").parentElement).toHaveTextContent("Firewalled");
    expect(screen.getByText("Kad UDP").parentElement).toHaveTextContent("Open");
    expect(screen.getByText(/server ID applies to the previous assignment/)).toBeInTheDocument();
    expect(screen.getByText("eD2K server ID").parentElement).toHaveTextContent("High ID");
    expect(screen.getByText("Upstream NAT").parentElement).toHaveTextContent(expected);
  });

  it("distinguishes a blocked external assignment from a bound or verified endpoint", () => {
    mount(settingsFixture(), { enabled: false }, null, { diagnostics: {
      readiness: "starting", egress: { ed2kServer: null, stun: null }, ed2kServerVerdict: "unknown",
      ed2kCallbackRefreshPending: false, kadTcpVerdict: "unknown", kadUdpVerdict: "unknown",
      buddyServing: { eligible: false, capacity: 0, limitingFactor: "disabled", active: 0, pending: 0, available: 0, oldestSecs: 0,
        admitted: 0, refused: 0, expired: 0, callbacks: 0, reasks: 0, dropped: 0, limited: 0, written: 0, forwardedBytes: 0,
          rendezvous: { received: 0, queued: 0, written: 0, hints: 0, punches: 0, failures: 0,
            incompatible: 0, refused: 0, unknown: 0, limited: 0, malformed: 0, expired: 0 } },
      forwardedPort: { source: "gluetun", status: "assigned", port: 45678, bindConflict: true,
        lastChangedAtUnixSecs: 1_800_000_000, lastConfirmedAtUnixSecs: 1_800_000_001 },
      endpoints: []
    } });
    expect(screen.getByText("Buddy slot limit").parentElement).toHaveTextContent("Serving disabled");
    expect(screen.getByText("Available slots").parentElement).toHaveTextContent("0");
    expect(screen.getByText("Port source").parentElement).toHaveTextContent("Gluetun");
    expect(screen.getByText("Assigned peer port").parentElement).toHaveTextContent("45678");
    expect(screen.getByText(/Port in use or restricted/)).toBeInTheDocument();
    expect(screen.queryByText("Peer-reported endpoint")).toBeNull();
    expect(screen.getByText("Kad TCP").parentElement).toHaveTextContent("Unknown");
    expect(screen.getByText("Kad UDP").parentElement).toHaveTextContent("Unknown");
    expect(screen.queryByText(/server ID applies to the previous assignment/)).toBeNull();
    expect(screen.queryByText("Rendezvous forwarded")).toBeNull();
    expect(screen.queryByText("eD2K peer TCP listener")).toBeNull();
  });

  it.each([
    { limitingFactor: "upload" as const, capacity: 0, reason: "Upload limit" },
    { limitingFactor: "operator" as const, capacity: 2, reason: "Configured slot limit" },
    { limitingFactor: "connections" as const, capacity: 2, reason: "Connection limit" },
  ])("explains why new Buddy offers pause after a $limitingFactor reduction", ({ limitingFactor, capacity, reason }) => {
    mount(settingsFixture(), null, null, { diagnostics: {
      readiness: "ready", egress: { ed2kServer: null, stun: null }, ed2kServerVerdict: "high_id",
      ed2kCallbackRefreshPending: false, kadTcpVerdict: "open", kadUdpVerdict: "open",
      buddyServing: { eligible: true, capacity, limitingFactor, active: 2, pending: 1, available: 0, oldestSecs: 70,
        admitted: 3, refused: 1, expired: 0, callbacks: 3, reasks: 1, dropped: 2, limited: 1, written: 3, forwardedBytes: 120,
        rendezvous: { received: 0, queued: 0, written: 0, hints: 0, punches: 0, failures: 0,
          incompatible: 0, refused: 0, unknown: 0, limited: 0, malformed: 0, expired: 0 } },
      forwardedPort: { source: "configured", status: "configured", port: null, bindConflict: false,
        lastConfirmedAtUnixSecs: null, lastChangedAtUnixSecs: null },
      endpoints: [],
    } });
    expect(screen.getByText("Serving Kad Buddies").parentElement).toHaveTextContent(`2 / ${capacity}`);
    expect(screen.getByText("Buddy slot limit").parentElement).toHaveTextContent(reason);
    expect(screen.getByText("Available slots").parentElement).toHaveTextContent("0");
    expect(screen.getByText(/New Buddy offers are paused/)).toHaveAttribute("role", "status");
  });

  it("distinguishes conflicting gateway observations from the configured hint", () => {
    mount(settingsFixture(), { enabled: true, gatewayDiscovered: true, gateway: { externalIp: "100.64.0.1" },
      externalIpOverride: "192.0.2.7", observedExternalAddresses: ["100.64.0.1", "203.0.113.9"] });
    expect(screen.getByText("Upstream NAT").parentElement).toHaveTextContent("Gateway addresses differ");
    expect(screen.getByText("Gateway WAN IPv4").parentElement).toHaveTextContent("100.64.0.1");
    expect(screen.getByText("Configured external IPv4").parentElement).toHaveTextContent("192.0.2.7");
  });

  it("keeps the router's actual WAN address visible with a manual hint", () => {
    mount(settingsFixture(), { enabled: true, gatewayDiscovered: true,
      gateway: { externalIp: "100.64.0.1" }, externalIpOverride: "192.0.2.7" });
    expect(screen.getByText("Upstream NAT").parentElement).toHaveTextContent("Likely carrier NAT");
  });

  it("keeps a separate VPN egress address out of the gateway verdict", () => {
    mount(settingsFixture(), { enabled: true, gatewayDiscovered: true, gateway: { externalIp: "203.0.113.8" } },
      { enabled: true, egressVerified: true, publicIp: "198.51.100.9" });
    expect(screen.getByText("Upstream NAT").parentElement).toHaveTextContent("Unknown");
    expect(screen.getByText("Verified 198.51.100.9")).toBeInTheDocument();
  });
});

describe("canonical settings", () => {
  it("discloses public IP checks and saves STUN separately from discovery lists", async () => {
    const { patch, session } = mount();
    const name = "Use public STUN servers";
    const stun = screen.getByLabelText(name, { exact: true });
    const lists = screen.getByLabelText("Fetch initial discovery lists automatically", { exact: true });
    expect(lists).toHaveAccessibleDescription(/Providers see your IP address/);
    expect(stun).toHaveAccessibleDescription(/Google, Cloudflare, Nextcloud or Twilio.*IP address and UDP port.*VPN Guard/);
    expect(screen.getByText("security.vpnGuard.allowedPublicIpCidrs").parentElement)
      .toHaveTextContent(/Block mode.*STUN and HTTPS checks even when Use public STUN servers is off/);
    expect(stun).toBeChecked();
    useCustom(name);
    fireEvent.click(stun);
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993", set: { network: { publicStun: false } }
    }, session.signal));
    expect(await screen.findByText("Saved changes require a daemon restart.")).toBeVisible();
    expect(lists).toBeChecked();
  });

  it("uses Unicode whitespace for required interface text and preserves its spelling", () => {
    const field = settingsSurfaceFixture.fields.find((item) => item.key === "network.p2p.bindInterface")!;
    const draft = { mode: "custom" as const, text: "\u0085", unset: false };
    expect(() => parseSetting(field, draft)).toThrow("at least one non-whitespace character");
    const text = "\u00a0eth0\u3000";
    expect(parseSetting(field, { ...draft, text })).toBe(text);
    expect(parseSetting(field, { ...draft, text: "\ufeff" })).toBe("\ufeff");
    expect(parseSetting(field, { ...draft, unset: true })).toBeNull();
  });

  it("turns off Buddy retention independently of serving and first-run discovery", async () => {
    const { patch, session } = mount();
    const name = "Remember Kad Buddies across restarts";
    const input = screen.getByLabelText(name, { exact: true });
    expect(input).toBeChecked();
    expect(input).toHaveAccessibleDescription(/clears saved candidates/);
    useCustom(name);
    fireEvent.click(input);
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993", set: { network: { rememberKadBuddies: false } }
    }, session.signal));
    await waitFor(() => expect(input).toBeEnabled());
    expect(input).not.toBeChecked();
    expect(screen.queryByText("Saved changes require a daemon restart.")).toBeNull();
  });

  it("validates both Kad limits and saves zero Buddy slots as a live setting", async () => {
    const { patch, session } = mount();
    const slots = "Maximum Kad Buddy slots";
    const rate = "Kad publishing packets per second";
    const input = screen.getByLabelText(slots, { exact: true });
    expect(input).toHaveValue("8");
    expect(input).toHaveAccessibleDescription(/can still use its own Buddy/);
    expect(screen.getByLabelText(rate, { exact: true })).toHaveAccessibleDescription(/2–128 packets per second/);
    useCustom(slots);
    useCustom(rate);
    fill(slots, "9");
    fill(rate, "1");
    expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled();
    fill(slots, "0");
    expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled();
    fill(rate, "2");
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993",
      set: { sharing: { kadBuddyMaxSlots: 0, kadPublishMaxPacketsPerSecond: 2 } }
    }, session.signal));
    await waitFor(() => expect(input).toBeEnabled());
    expect(input).toHaveValue("0");
    expect(screen.queryByText("Saved changes require a daemon restart.")).toBeNull();
  });

  it("copies a validated TCP port once and saves two independent settings in one revision", async () => {
    const { patch, session } = mount();
    const copy = screen.getByRole("button", { name: "Copy TCP port to UDP" });
    useCustom("TCP listening port");
    fill("TCP listening port", "65536");
    expect(copy).toBeDisabled();
    fill("TCP listening port", "45678");
    fireEvent.click(copy);
    const udp = screen.getByLabelText("UDP listening port", { exact: true });
    expect(udp).toBeEnabled();
    expect(udp).toHaveValue("45678");
    fill("TCP listening port", "45679");
    expect(udp).toHaveValue("45678");
    fill("TCP listening port", "45678");
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993", set: { network: { p2p: { tcpPort: 45678, udpPort: 45678 } } }
    }, session.signal));
    expect(patch).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.getByText("Saved changes require a daemon restart.")).toBeInTheDocument());
    expect(screen.getByText("Running: 20019")).toBeInTheDocument();
    expect(screen.getByText("Running: 20020")).toBeInTheDocument();
  });

  it("selects a port source without copying temporary grants into saved ports", async () => {
    const { patch, session } = mount();
    const source = screen.getByLabelText("Peer port source", { exact: true });
    expect(source).toHaveDisplayValue("Configured listeners");
    useCustom("Peer port source");
    fireEvent.change(source, { target: { value: "leaseFile" } });
    expect(screen.getByText(/Both listeners will wait/)).toBeInTheDocument();
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993", set: { network: { p2p: { forwardedPortSource: "leaseFile" } } }
    }, session.signal));
  });

  it("selects the stock client identity and shows it is pending restart", async () => {
    const { patch, session } = mount();
    const identity = screen.getByLabelText("Client identity", { exact: true });
    expect(identity).toHaveDisplayValue("eMuleBB Rust");
    expect(identity).toBeDisabled();
    useCustom("Client identity");
    fireEvent.change(identity, { target: { value: "stockEmule072a" } });
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({
      expectedRevision: "9007199254740993", set: { network: { wireIdentity: "stockEmule072a" } }
    }, session.signal));
    await waitFor(() => expect(screen.getByText("Saved changes require a daemon restart.")).toBeInTheDocument());
    expect(identity).toHaveDisplayValue("Stock eMule 0.72a");
    expect(screen.getByText("Running: eMuleBB Rust")).toBeInTheDocument();
    expect(screen.getByLabelText("Nickname", { exact: true })).toHaveValue("https://emulebb.org");
  });

  it("resets a custom leaf and shows saved versus running state", async () => {
    const snapshot = settingsFixture();
    Object.assign(savedSetting(snapshot.data.saved, "storage.incomingDirectory"), { mode: "custom", value: "custom-incoming" });
    setSetting(snapshot.data.effective, "storage.incomingDirectory", "custom-incoming");
    const { patch, session } = mount(snapshot);
    useCustom("Incoming directory");
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({ expectedRevision: "9007199254740993", reset: ["storage.incomingDirectory"] }, session.signal));
    await waitFor(() => expect(screen.getByText("Saved changes require a daemon restart.")).toBeInTheDocument());
    expect(screen.getByText("Running: custom-incoming")).toBeInTheDocument();
    expect(screen.getByLabelText("Incoming directory", { exact: true })).toHaveValue("incoming");
    expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled();
  });

  it("keeps nullable automatic selection distinct from a custom integer", async () => {
    const { patch, session } = mount();
    useCustom("Max concurrent downloads");
    expect(screen.getByLabelText("Not set for Max concurrent downloads")).toBeChecked();
    fireEvent.click(screen.getByLabelText("Not set for Max concurrent downloads"));
    fill("Max concurrent downloads", "16");
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({ expectedRevision: "9007199254740993", set: { transfers: { maxConcurrentDownloads: 16 } } }, session.signal));
    await waitFor(() => expect(screen.getByLabelText("Use default for Max concurrent downloads")).toBeEnabled());
    useCustom("Max concurrent downloads");
    await waitFor(() => expect(screen.getByRole("button", { name: /^Save$/ })).toBeEnabled());
    save();
    await waitFor(() => expect(patch).toHaveBeenLastCalledWith({ expectedRevision: "9007199254740994", reset: ["transfers.maxConcurrentDownloads"] }, session.signal));
  });

  it("validates metadata bounds and sends only the edited nested keys", async () => {
    const { patch, session } = mount();
    useCustom("Servers · Keepalive minutes");
    fill("Servers · Keepalive minutes", "1441");
    expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled();
    expect(patch).not.toHaveBeenCalled();
    fill("Servers · Keepalive minutes", "20");
    useCustom("Servers · Safe connect");
    fireEvent.click(screen.getByLabelText("Servers · Safe connect", { exact: true }));
    save();
    await waitFor(() => expect(patch).toHaveBeenCalledWith({ expectedRevision: "9007199254740993",
      set: { network: { servers: { keepaliveMinutes: 20, safeConnect: true } } } }, session.signal));
  });

  it("retains edits on conflict and reloads only after an explicit discard", async () => {
    const { patch, read } = mount();
    patch.mockRejectedValueOnce(new RestError("Saved settings changed.", 409, "SETTINGS_CONFLICT"));
    useCustom("Nickname"); fill("Nickname", "Sample Client"); save();
    await waitFor(() => expect(screen.getByText(/Your edits are kept/)).toBeInTheDocument());
    expect(screen.getByLabelText("Nickname", { exact: true })).toHaveValue("Sample Client");
    expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled();
    expect(read).not.toHaveBeenCalled();
    expect(patch).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Discard and reload" }));
    await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByLabelText("Nickname", { exact: true })).toHaveValue("https://emulebb.org"));
    expect(patch).toHaveBeenCalledTimes(1);
  });

  it("does not retry an unknown save outcome", async () => {
    const { patch, read } = mount();
    patch.mockRejectedValueOnce(new TypeError("Connection lost"));
    useCustom("Temp directory"); fill("Temp directory", "custom-temp"); save();
    await waitFor(() => expect(screen.getByText(/Read the current settings before another save/)).toBeInTheDocument());
    expect(screen.getByLabelText("Temp directory", { exact: true })).toHaveValue("custom-temp");
    expect(read).not.toHaveBeenCalled();
    expect(patch).toHaveBeenCalledTimes(1);
  });

  it("admits at most one save while its response is pending", async () => {
    const { patch } = mount();
    let complete!: (value: SettingsSnapshot) => void;
    patch.mockImplementationOnce(() => new Promise((resolve) => { complete = resolve; }));
    useCustom("Nickname"); fill("Nickname", "Sample Client"); save(); save();
    await waitFor(() => expect(patch).toHaveBeenCalledTimes(1));
    complete(applySettingsFixture(settingsFixture(), { expectedRevision: "9007199254740993", set: { network: { nickname: "Sample Client" } } }));
    await waitFor(() => expect(screen.getByRole("button", { name: /^Save$/ })).toBeDisabled());
  });

  it.each(["PATCH", "GET"])("does not publish a late %s response from an ended Settings session", async (method) => {
    const { patch, read, saved, session } = mount();
    let complete!: (value: SettingsSnapshot) => void;
    const held = new Promise<SettingsSnapshot>((resolve) => { complete = resolve; });
    const nickname = screen.getByLabelText<HTMLInputElement>("Nickname", { exact: true });
    const savedNickname = nickname.value;
    if (method === "PATCH") {
      patch.mockReturnValueOnce(held);
      const expectedNickname = "Held draft";
      useCustom("Nickname");
      fill("Nickname", expectedNickname);
      save();
      expect(nickname).toHaveValue(expectedNickname);
      expect(patch).toHaveBeenCalledExactlyOnceWith(
        { expectedRevision: "9007199254740993", set: { network: { nickname: expectedNickname } } },
        session.signal,
      );
    } else {
      read.mockReturnValueOnce(held);
      fireEvent.click(screen.getByRole("button", { name: /^Reload$/ }));
      expect(read).toHaveBeenCalledExactlyOnceWith(session.signal);
    }

    await act(async () => { session.abort(); });
    expect(nickname).toHaveValue(savedNickname);
    expect(screen.getByRole("button", { name: /^Reload$/ })).toBeEnabled();
    await act(async () => {
      complete(applySettingsFixture(settingsFixture(), {
        expectedRevision: "9007199254740993", set: { network: { nickname: "Previous session" } },
      }));
      await held;
    });
    expect(saved).not.toHaveBeenCalled();
    expect(nickname).toHaveValue(savedNickname);
  });

  it("reports live application failure without claiming that saved values are running", () => {
    const snapshot = settingsFixture();
    Object.assign(savedSetting(snapshot.data.saved, "transfers.uploadLimitBytesPerSecond"), { mode: "custom", value: 4000 });
    snapshot.data.application.failed = [{ key: "transfers.uploadLimitBytesPerSecond", code: "APPLY_FAILED", message: "Runtime application failed", truncated: false }];
    mount(snapshot);
    expect(screen.getByText(/Runtime application failed/)).toBeInTheDocument();
    expect(screen.getByText("Running: 6348800")).toBeInTheDocument();
    expect(screen.getByText("rest.api_key")).toBeInTheDocument();
  });
});
