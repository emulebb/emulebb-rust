import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { RefreshCw, Save } from "lucide-preact";
import { RestClient, RestError, type BuddyServingLimit, type ForwardedPortDiagnostics, type IpFilterStatus, type KadFirewallVerdict, type NatStatus, type NetworkReadiness, type NetworkStatus, type VpnGuardStatus } from "./api";
import { OperationCancelledError, type RunFunction } from "./views";
import { errorMessage } from "./format";
import { Metric } from "./components";
import {
  parseSetting, savedSetting, settingAt, settingLabel, settingsDraft, settingsPatch, settingText,
  type SettingDraft, type SettingField, type SettingsDraft, type SettingsSnapshot, type SettingsSurface, type SettingsValue
} from "./settingsModel";

export type SettingsStatusCard = "network" | "nat" | "vpnGuard" | "ipFilter";

/** Both status reads and reload replies describe the running daemon, including a no-op reload. */
export function canReloadIpFilter(status: IpFilterStatus | null) {
  return status?.configured === true && status.reloadable === true;
}

export function focusSettingsSection(name: string) {
  const element = Array.from(document.querySelectorAll<HTMLElement>("[data-settings-section]"))
    .find((item) => item.dataset.settingsSection === name);
  element?.scrollIntoView?.({ block: "start", behavior: "smooth" });
  element?.focus({ preventScroll: true });
}

export function SettingsView(props: {
  settings: SettingsSnapshot | null;
  surface: SettingsSurface | null;
  networkStatus: NetworkStatus | null;
  natStatus: NatStatus | null;
  ipFilterStatus: IpFilterStatus | null;
  vpnGuardStatus: VpnGuardStatus | null;
  editorReadError: string;
  statusReadErrors: Partial<Record<SettingsStatusCard, string>>;
  refreshNat: () => void;
  probeVpnGuard: () => void;
  reloadIpFilter: () => void;
  ipFilterReloading?: boolean;
  focusedSection: string | null;
  client: RestClient;
  sessionSignal: AbortSignal;
  run: RunFunction;
  onSettingsSaved: (settings: SettingsSnapshot) => void;
  openSection: (name: string) => void;
  registerDraft?: (restore: (() => void) | null) => void;
}) {
  // WHY: A late read on tab re-entry must not replace a draft or silently
  // advance its save revision. Keep the original fields and snapshot together.
  const [edit, setEdit] = useState<{
    snapshot: SettingsSnapshot; surface: SettingsSurface; draft: SettingsDraft;
  } | null>(null);
  const surface = edit?.surface ?? props.surface;
  const fields = surface?.fields;
  const snapshot = edit?.snapshot ?? props.settings;
  const editorLoaded = Boolean(snapshot && fields);
  const baseline = useMemo<SettingsDraft>(() => snapshot && fields ? settingsDraft(snapshot, fields) : {}, [snapshot, fields]);
  const draft = edit?.draft ?? baseline;
  const [busy, setBusy] = useState(false);
  const admission = useRef<AbortSignal | null>(null);
  const release = (signal: AbortSignal) => {
    if (admission.current !== signal) return;
    admission.current = null;
    setBusy(false);
  };
  const [needsReload, setNeedsReload] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [issues, setIssues] = useState<Record<string, string>>({});
  const clearEdit = () => {
    setEdit(null); setNeedsReload(false); setSaveError(""); setIssues({});
  };
  const editor = useRef<HTMLElement>(null);
  const lastControl = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    // A request from an ended session must neither hold this editor busy
    // nor clear a newer session's admission when the old request finishes.
    const reset = () => {
      admission.current = null;
      setBusy(false);
      lastControl.current = null;
      clearEdit();
    };
    reset();
    props.sessionSignal.addEventListener("abort", reset, { once: true });
    return () => props.sessionSignal.removeEventListener("abort", reset);
  }, [props.sessionSignal]);
  useEffect(() => {
    if (props.focusedSection) focusSettingsSection(props.focusedSection);
  }, [props.focusedSection, editorLoaded]);

  const mappings = props.natStatus?.mappings?.length;
  const filter = props.ipFilterStatus;
  const digest = filter?.loadedSha256;
  const filterRestartPending = snapshot?.data.application.pendingRestart.some((key) => key.startsWith("security.ipFilter."));
  const diagnostics = props.networkStatus?.diagnostics;
  const assignment = diagnostics?.forwardedPort;
  const serving = diagnostics?.buddyServing;
  const recovery = diagnostics?.kadRecovery;
  const rendezvous = serving?.rendezvous;
  const binding = props.networkStatus?.binding;
  const ready = fields?.every((field) => draft[field.key]);
  const dirty = ready && edit !== null && JSON.stringify(draft) !== JSON.stringify(baseline);
  useLayoutEffect(() => {
    if (edit && !dirty && !needsReload) clearEdit();
  }, [edit, dirty, needsReload]);
  useLayoutEffect(() => {
    const signal = props.sessionSignal;
    if (!dirty || signal.aborted) return;
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (signal.aborted) return;
      event.preventDefault();
      event.returnValue = true;
    };
    const unregister = () => {
      props.registerDraft?.(null);
      window.removeEventListener("beforeunload", beforeUnload);
    };
    props.registerDraft?.(() => {
      if (signal.aborted) return;
      const target = lastControl.current;
      if (target?.isConnected && !target.matches(":disabled")) target.focus();
      else editor.current?.focus();
    });
    window.addEventListener("beforeunload", beforeUnload);
    signal.addEventListener("abort", unregister, { once: true });
    return () => {
      signal.removeEventListener("abort", unregister);
      unregister();
    };
  }, [dirty, props.registerDraft, props.sessionSignal]);
  const errors = new Map<string, string>();
  if (ready && fields) for (const field of fields) {
    try { parseSetting(field, draft[field.key]); }
    catch (caught) { errors.set(field.key, errorMessage(caught)); }
  }
  const groups = [...new Set(fields?.map((field) => field.key.split(".")[0]))];
  const update = (key: string, item: SettingDraft) => {
    if (!snapshot || !surface) return;
    setEdit((current) => ({ snapshot, surface, draft: { ...(current?.draft ?? baseline), [key]: item } }));
    setIssues((current) => { const next = { ...current }; delete next[key]; return next; });
  };
  const save = async () => {
    const signal = props.sessionSignal;
    if (signal.aborted) throw new OperationCancelledError();
    if (!snapshot || !fields || admission.current || !ready || !dirty || errors.size || needsReload) return;
    const patch = settingsPatch(snapshot, fields, draft);
    if (!patch) return;
    admission.current = signal; setBusy(true); setSaveError(""); setIssues({});
    try {
      const next = await props.client.patchSettings(patch, signal);
      // WHY: A completed server write or response can outlive browser cancellation.
      if (signal.aborted || admission.current !== signal) return;
      clearEdit();
      props.onSettingsSaved(next);
    } catch (caught) {
      if (signal.aborted || admission.current !== signal) return;
      const reload = !(caught instanceof RestError) || caught.status === 409 || caught.status >= 500;
      setNeedsReload(reload);
      setSaveError(reload ? `${errorMessage(caught)} Your edits are kept. Read the current settings before another save.` : errorMessage(caught));
      if (caught instanceof RestError && caught.details && typeof caught.details === "object") {
        const items = (caught.details as { issues?: unknown }).issues;
        if (Array.isArray(items)) setIssues(Object.fromEntries(items.filter((item) => item && typeof item.key === "string"
          && typeof item.message === "string" && fields.some((field) => field.key === item.key)).map((item) => [item.key, item.message])));
      }
      throw caught;
    } finally { release(signal); }
  };
  const reload = async () => {
    const signal = props.sessionSignal;
    if (signal.aborted) throw new OperationCancelledError();
    if (!fields || admission.current) return;
    admission.current = signal; setBusy(true);
    try {
      const next = await props.client.getSettings(signal);
      if (signal.aborted || admission.current !== signal) return;
      clearEdit();
      props.onSettingsSaved(next);
    }
    finally { release(signal); }
  };

  return <section class="panel card" ref={editor} tabIndex={-1} onFocusCapture={(event) => {
    const target = event.target;
    if (target instanceof HTMLElement && target.closest(".setting-editor")) lastControl.current = target;
  }}>
    <div class="section-title"><h2>Settings</h2>{snapshot && surface && <div class="settings-actions">
      <button class="btn" type="button" disabled={busy} onClick={() => void props.run(reload, "Settings reloaded")}><RefreshCw size={15} />{dirty || needsReload ? "Discard and reload" : "Reload"}</button>
      <button class="btn" type="button" disabled={busy || !dirty} onClick={() => {
        setEdit(needsReload && edit ? { ...edit, draft: baseline } : null);
        setIssues({});
      }}>Revert</button>
      <button class="btn" type="button" disabled={busy || !dirty || errors.size > 0 || needsReload}
        onClick={() => void props.run(save, "Settings saved")}><Save size={15} />Save</button>
    </div>}</div>
    {props.editorReadError && <p role="alert" class="field-error">{props.editorReadError}</p>}
    {(!snapshot || !surface) && <p class="empty">Settings are not loaded.</p>}
    {saveError && <p role="alert" class="field-error">{saveError}</p>}
    {snapshot && snapshot.data.application.pendingRestart.length > 0 && <div role="status" class="settings-application">
      <strong>Saved changes require a daemon restart.</strong>
      <ul>{snapshot.data.application.pendingRestart.map((key) => <li key={key}>{settingLabel(key)}</li>)}</ul>
    </div>}
    {snapshot && snapshot.data.application.failed.length > 0 && <div role="alert" class="field-error">
      <strong>Some saved settings could not be applied.</strong>
      <ul>{snapshot.data.application.failed.map((item) => <li key={item.key}>{settingLabel(item.key)}: {item.message}</li>)}</ul>
      <p>Apply an explicit settings update or restart the daemon to try again.</p>
    </div>}
    {ready && snapshot && surface && groups.map((group) => <div class="settings-control-section" key={group} data-settings-section={group} tabIndex={-1}>
      <h3>{group[0].toUpperCase() + group.slice(1)}</h3>
      {group === "storage" && <p>Enter 0 to size the free-space reserve automatically for each volume, or enter a positive number of bytes for a fixed reserve.</p>}
      <div class="settings-grid">
        {surface.fields.filter((field) => field.key.startsWith(group + ".")).map((field) => <SettingEditor key={field.key} field={field}
          draft={draft[field.key]} busy={busy} error={errors.get(field.key) ?? issues[field.key]}
          tcpPort={field.key === "network.p2p.udpPort" && draft["network.p2p.tcpPort"]
            ? errors.has("network.p2p.tcpPort") || issues["network.p2p.tcpPort"] ? null : draft["network.p2p.tcpPort"].text
            : undefined}
          running={settingAt(snapshot.data.effective, field.key) as SettingsValue}
          saved={savedSetting(snapshot.data.saved, field.key).value}
          schema={fieldSchema(surface, field.key)} onChange={(item) => update(field.key, item)} />)}
      </div>
    </div>)}
    <div class="settings-control-section" data-settings-section="network" tabIndex={-1}><h3>Network status</h3>
      {props.statusReadErrors.network && <p role="alert" class="field-error">{props.statusReadErrors.network}</p>}
      <div class="view-grid compact-grid">
        <Metric label="P2P readiness" value={diagnostics ? networkReadinessLabel[diagnostics.readiness] : "Unknown"} />
        <Metric label="Interface" value={binding?.resolveResult === "waiting"
          ? "Waiting for " + (binding.configuredInterfaceName || binding.configuredInterfaceId || "selected interface")
          : binding?.activeInterfaceName || binding?.activeInterfaceId || (props.networkStatus ? "Default" : "Unknown")} />
        <Metric label="eD2K server ID" value={diagnostics?.ed2kServerVerdict === "high_id" ? "High ID" : diagnostics?.ed2kServerVerdict === "low_id" ? "Low ID" : "Unknown"} />
        <Metric label="Kad TCP" value={kadVerdictLabel[diagnostics?.kadTcpVerdict ?? "unknown"]} />
        <Metric label="Kad UDP" value={kadVerdictLabel[diagnostics?.kadUdpVerdict ?? "unknown"]} />
        {diagnostics?.egress.ed2kServer && <Metric label="eD2K server-observed IPv4" value={diagnostics.egress.ed2kServer.publicIp} />}
        {diagnostics?.egress.stun && <Metric label="STUN outbound IPv4" value={diagnostics.egress.stun.publicIp} />}
      </div>
      {diagnostics?.ed2kCallbackRefreshPending && <p role="status">The TCP port assignment changed. The server ID applies to the previous assignment until the next login.</p>}
      {assignment && <div class="view-grid compact-grid">
        <Metric label="Port source" value={assignmentSource[assignment.source]} />
        {assignment.source !== "configured" && <>
          <Metric label="Assignment" value={assignmentReason[assignment.status]} />
          <Metric label="Assigned peer port" value={assignment.port === null ? "None" : String(assignment.port)} />
          {assignment.lastChangedAtUnixSecs !== null && <Metric label="Last port change" value={localTime(assignment.lastChangedAtUnixSecs)} />}
          {assignment.lastConfirmedAtUnixSecs !== null && <Metric label="Last assignment check" value={localTime(assignment.lastConfirmedAtUnixSecs)} />}
          {assignment.bindConflict && <p role="status" class="field-error">Port in use or restricted. Check that the daemon can bind both TCP and UDP on the tunnel. Automatic startup will retry.</p>}
        </>}
      </div>}
      {serving && (serving.capacity > 0 || serving.limitingFactor) && <div class="view-grid compact-grid">
        <Metric label="Serving Kad Buddies" value={serving.active + " / " + serving.capacity} />
        {serving.limitingFactor && <Metric label="Buddy slot limit" value={buddyLimitLabel[serving.limitingFactor] ?? "Unknown"} />}
        <Metric label="Available slots" value={serving.eligible || serving.limitingFactor === "disabled"
          ? String(serving.available) : "Awaiting reachability"} />
        <Metric label="Pending offers" value={String(serving.pending)} />
        <Metric label="Buddy signals written" value={String(serving.written)} />
        <Metric label="Buddy requests dropped" value={serving.dropped + " (" + serving.limited + " rate limited)"} />
      </div>}
      {serving && serving.pending + serving.active > serving.capacity &&
        <p role="status">New Buddy offers are paused. Existing connections and pending offers can finish.</p>}
      {recovery && diagnostics?.readiness === "ready" && <>
        {recovery.probeGradingPaused && <p role="status">Kad has stopped aging contacts after several networks went silent. Recovery probes continue.</p>}
        <details>
          <summary>Kad recovery</summary>
          <div class="view-grid compact-grid">
            <Metric label="Contacts held for recheck" value={String(recovery.heldContacts)} />
            <Metric label="Aging pauses" value={String(recovery.agingPauses)} />
            <Metric label="Probes during pauses" value={String(recovery.probesWhilePaused)} />
            <Metric label="Buddy candidates in memory" value={String(recovery.buddyCandidates)} />
            <Metric label="Candidates with missed replies" value={String(recovery.unansweredBuddyCandidates)} />
            <Metric label="Buddy reasks admitted" value={String(recovery.buddyReasksAccepted)} />
            <Metric label="Reask queue full" value={String(recovery.buddyReasksFull)} />
            <Metric label="Reask queue closed" value={String(recovery.buddyReasksClosed)} />
          </div>
          <p class="hint">Reask counts describe the local queue. A peer may still be unreachable. Counts reset with the listener.</p>
        </details>
      </>}
      {rendezvous && rendezvous.received > 0 && <div class="view-grid compact-grid">
        <Metric label="Rendezvous forwarded" value={rendezvous.written + " of " + rendezvous.received + " requests"} />
        <Metric label="Endpoint hints sent" value={String(rendezvous.hints)} />
        <Metric label="Hole punches sent" value={String(rendezvous.punches)} />
        <Metric label="Incompatible transports" value={String(rendezvous.incompatible)} />
        <Metric label="Malformed or expired" value={String(rendezvous.malformed + rendezvous.expired)} />
        <Metric label="Rendezvous rate limited" value={String(rendezvous.limited)} />
      </div>}
      {diagnostics?.endpoints.map((endpoint) => <div class="view-grid compact-grid" key={endpoint.role + ':' + endpoint.localAddress}>
        <Metric label={endpoint.role === "ed2k_peer_tcp" ? "eD2K peer TCP listener" : "Kad UDP listener"} value={endpoint.localAddress} />
        <Metric label="Advertised port" value={String(endpoint.advertisedPort)} />
        <Metric label="Peer-reported endpoint" value={endpoint.inbound.status === "peer_verified"
          ? `Peer verified ${endpoint.inbound.externalAddress}`
          : "Unknown"} />
        {endpoint.inbound.status === "peer_verified" && <Metric label="Last inbound verification" value={localTime(endpoint.inbound.observedAtUnixSecs)} />}
      </div>)}
    </div>
    <div class="settings-control-section" data-settings-section="nat" tabIndex={-1}><h3>NAT status</h3>
      {props.statusReadErrors.nat && <p role="alert" class="field-error">{props.statusReadErrors.nat}</p>}
      <div class="view-grid compact-grid">
        <Metric label="NAT" value={props.natStatus?.enabled === undefined ? "Unknown" : props.natStatus.enabled ? "Enabled" : "Off"} />
        <Metric label="Gateway" value={props.natStatus?.gatewayDiscovered === undefined ? "Unknown"
          : props.natStatus.gatewayDiscovered ? "Discovered" : "Not discovered"} />
        <Metric label="Granted mappings" value={mappings?.toString() ?? "Unknown"} />
        <Metric label="Upstream NAT" value={upstreamNatStatus(props.natStatus, diagnostics?.egress)} />
        {props.natStatus?.gateway?.externalIp && <Metric label="Gateway WAN IPv4" value={props.natStatus.gateway.externalIp} />}
        {props.natStatus?.externalIpOverride && <Metric label="Configured external IPv4" value={props.natStatus.externalIpOverride} />}
      </div>
      {props.natStatus?.mappings?.map((grant) => <div class="view-grid compact-grid" key={grant.protocol + ":" + grant.localAddr}>
        <Metric label={grant.protocol.toUpperCase() + " mapping"} value={grant.localAddr + " → " + grant.externalAddr} />
        <Metric label="Provider" value={grant.backend === "upnp" ? "UPnP" : props.natStatus?.protocol || "PCP / NAT-PMP"} />
        <Metric label="Lease at last check" value={grant.leaseKind === "finite"
          ? grant.leaseExpiresInSecs + " s remaining" : grant.leaseKind === "permanent" ? "Permanent" : "Unknown"} />
      </div>)}
      {props.natStatus?.lastError && <p class="field-error" role="status">{props.natStatus.lastError}</p>}
      <button class="btn" type="button" onClick={props.refreshNat}>Refresh NAT</button>
    </div>
    <div class="settings-control-section" data-settings-section="vpnGuard" tabIndex={-1}><h3>VPN Guard</h3>
      {props.statusReadErrors.vpnGuard && <p role="alert" class="field-error">{props.statusReadErrors.vpnGuard}</p>}
      <div class="view-grid compact-grid"><Metric label="Guard" value={props.vpnGuardStatus?.enabled === undefined ? "Unknown" : props.vpnGuardStatus.enabled ? "Enabled" : "Off"} />
        <Metric label="Egress" value={props.vpnGuardStatus?.enabled === undefined ? "Unknown" : !props.vpnGuardStatus.enabled ? "Off" : props.vpnGuardStatus.egressVerified ? (props.vpnGuardStatus.publicIp ? `Verified ${props.vpnGuardStatus.publicIp}` : "Verified") : props.vpnGuardStatus.egressBlockReason || "Not verified"} /></div>
      <button class="btn" type="button" onClick={props.probeVpnGuard}>Probe VPN Guard</button>
    </div>
    <div class="settings-control-section" data-settings-section="ipFilter" tabIndex={-1}><h3>IP Filter</h3>
      {props.statusReadErrors.ipFilter && <p role="alert" class="field-error">{props.statusReadErrors.ipFilter}</p>}
      <div class="view-grid compact-grid"><Metric label="Configured" value={filter?.configured === undefined ? "Unknown" : filter.configured ? "Yes" : "No"} />
        <Metric label="Reloadable" value={filter?.reloadable === undefined ? "Unknown" : filter.reloadable ? "Yes" : "No"} />
        <Metric label="Ranges" value={String(filter?.rangeCount ?? "Unknown")} />
        <Metric label="Level" value={String(filter?.level ?? "Unknown")} /></div>
      <dl class="workflow-facts">
        <div><dt>Active file</dt><dd>{filter?.configured === false ? "None" : filter?.path || "Unknown"}</dd></div>
        <div><dt>Loaded SHA-256</dt><dd class="font-monospace">
          {typeof digest === "string" && /^[0-9a-f]{64}$/.test(digest) ? digest : "Unavailable"}
        </dd></div>
      </dl>
      {filter?.configured === false && <p class="hint">No IP filter file is configured for the running daemon.</p>}
      {filterRestartPending && <p role="status">Restart the daemon to apply saved IP filter changes. Reload uses the active file and level.</p>}
      <button class="btn" type="button" disabled={!canReloadIpFilter(filter) || props.ipFilterReloading}
        aria-busy={props.ipFilterReloading} onClick={props.reloadIpFilter}>
        {props.ipFilterReloading ? "Reloading IP filter…" : "Reload IP filter"}
      </button>
    </div>
    {surface && <div class="settings-control-section"><h3>Bootstrap REST</h3><div class="settings-resource-list">
      {surface.bootstrap.map((item) => <div class="settings-resource-row" key={item.path}><div><strong>{item.path}</strong><span>{item.description}</span><code>{item.route}</code></div><span class="setting-badge">Restart</span></div>)}
    </div></div>}
    {surface && <div class="settings-section-resources"><h3>Sections</h3><div class="settings-resource-list">
      {surface.resources.map((item) => <div class="settings-resource-row" key={item.name}><div><strong>{item.uiSection}</strong><span>{item.description}</span></div>
        <button class="btn" type="button" aria-label={`Open ${item.uiSection}`} onClick={() => props.openSection(item.name)}>Open</button></div>)}
    </div></div>}
  </section>;
}

const assignmentSource: Record<ForwardedPortDiagnostics["source"], string> = {
  configured: "Configured listeners", gluetun: "Gluetun", leaseFile: "External lease file"
};

const assignmentReason: Record<ForwardedPortDiagnostics["status"], string> = {
  configured: "Configured", waiting: "Waiting for a fresh assignment", assigned: "Assigned",
  refresh_delayed: "Refresh delayed. Check the forwarding service.",
  missing: "No assignment. Check provider forwarding and the mounted files.",
  expired: "Stale assignment. Renew it for the current tunnel.",
  invalid: "Invalid assignment. Supply one port and check the input format.",
  unauthorized: "Access denied. Check file permissions and the control role.",
  management_conflict: "Port conflicts with a management listener.",
  route_unavailable: "Waiting for the selected tunnel"
};

function localTime(seconds: number) {
  return new Date(seconds * 1000).toLocaleString();
}

const buddyLimitLabel: Record<BuddyServingLimit, string> = {
  disabled: "Serving disabled",
  operator: "Configured slot limit",
  hardCeiling: "Daemon maximum",
  connections: "Connection limit",
  upload: "Upload limit",
  uploadUnspecified: "No upload limit specified",
};

function settingHint(field: SettingField): string | undefined {
  if (field.key === "network.rememberKadBuddies") {
    return "Save up to 16 recently verified candidates for 14 days. Turning this off clears saved candidates immediately and keeps current connections. Kad checks each candidate again before use.";
  }
  if (field.key === "network.autoSeedDiscovery") {
    return "On restart, fetch missing lists for enabled networks from upd.emule-security.org. Server list fallbacks are emuling.gitlab.io and www.gruk.org. Providers see your IP address. Leave off to import server.met or nodes.dat yourself.";
  }
  if (field.key === "network.publicStun") {
    return "After P2P starts, ask Google, Cloudflare, Nextcloud or Twilio for your public IPv4 address. These servers see your IP address and UDP port. With this off, obfuscated UDP requests may wait until a peer or server reports your address. VPN Guard can still use STUN and HTTPS.";
  }
  if (field.key === "security.vpnGuard.allowedPublicIpCidrs") {
    return "In Block mode, setting allowed public IP networks requires independent STUN and HTTPS checks even when Use public STUN servers is off. These services see your IP address and port.";
  }
  if (field.rule.kind !== "integer") return undefined;
  if (field.key === "sharing.kadBuddyMaxSlots") {
    return `Set 0 to stop serving other peers immediately. This daemon can still use its own Buddy. Upload and connection limits may reduce the maximum of ${field.rule.max} slots.`;
  }
  if (field.key === "sharing.kadPublishMaxPacketsPerSecond") {
    return `Limit Kad file announcements to ${field.rule.min}–${field.rule.max} packets per second. Peer and network limits may reduce the rate.`;
  }
  return undefined;
}

const kadVerdictLabel: Record<KadFirewallVerdict, string> = {
  unknown: "Unknown", open: "Open", firewalled: "Firewalled"
};

const networkReadinessLabel: Record<NetworkReadiness, string> = {
  disabled: "Disabled",
  waiting_for_binding: "Waiting for binding",
  blocked_by_vpn_guard: "Blocked by VPN Guard",
  starting: "Starting",
  stopped: "Stopped",
  ready: "Ready",
};

function upstreamNatStatus(status: NatStatus | null, egress: NetworkStatus["diagnostics"]["egress"] | undefined): string {
  const wanAddress = status?.gateway?.externalIp;
  if (!status?.enabled || !status.gatewayDiscovered || !wanAddress || wanAddress === "0.0.0.0") return "Unknown";

  // Gateway observations and VPN egress probes do not prove the same inbound path.
  if (status.observedExternalAddresses?.some((address) => address !== wanAddress)) return "Gateway addresses differ";
  if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(wanAddress)) return "Unknown";
  const octets = wanAddress.split(".").map(Number);
  if (octets.some((octet) => octet > 255)) return "Unknown";

  const server = egress?.ed2kServer?.publicIp;
  const stun = egress?.stun?.publicIp;
  if (server && stun && server !== stun) return "TCP and UDP exits differ";

  const [first, second] = octets;
  if (first === 100 && second >= 64 && second <= 127) return "Likely carrier NAT";
  if (first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168)) {
    return "Possible upstream NAT";
  }
  if ((server ?? stun) && (server ?? stun) !== wanAddress) return "Possible double NAT or different exit";
  return "Unknown";
}

function fieldSchema(surface: SettingsSurface, key: string): Record<string, unknown> {
  let schema = surface.schemas.SettingsValues as Record<string, unknown>;
  for (const part of key.split(".")) schema = (schema.properties as Record<string, Record<string, unknown>>)?.[part] ?? {};
  return schema;
}

function SettingEditor(props: { field: SettingField; draft: SettingDraft; busy: boolean; error?: string; running: SettingsValue;
  tcpPort?: string | null | undefined; saved: SettingsValue; schema: Record<string, unknown>; onChange: (draft: SettingDraft) => void }) {
  const { field, draft } = props;
  const label = settingLabel(field.key);
  const hint = settingHint(field);
  const hintId = hint ? "setting-hint-" + field.key : undefined;
  const volumeReserve = ["storage.minFreeProfileBytes", "storage.minFreeTempBytes", "storage.minFreeIncomingBytes"].includes(field.key);
  const disabled = props.busy || draft.mode === "default" || draft.unset;
  const list = ["dnsServers", "natBackends", "ipv4Cidrs"].includes(field.rule.kind);
  const values = Array.isArray(props.schema.enum) ? props.schema.enum.filter((item): item is string => typeof item === "string") : [];
  const valueLabel = (value: SettingsValue) => {
    if (volumeReserve && value === 0) return "Automatic";
    if (field.rule.kind === "wireIdentity" && value === "emulebbRust") return "eMuleBB Rust";
    if (field.rule.kind === "wireIdentity" && value === "stockEmule072a") return "Stock eMule 0.72a";
    if (field.rule.kind === "forwardedPortSource" && typeof value === "string" && Object.hasOwn(assignmentSource, value)) {
      return assignmentSource[value as ForwardedPortDiagnostics["source"]];
    }
    return displayValue(value);
  };
  const change = (text: string) => props.onChange({ ...draft, text });
  return <fieldset class="setting-editor" disabled={props.busy}>
    <legend>{label} {field.application === "restart" && <span class="setting-badge">Restart</span>}</legend>
    <code class="setting-key">{field.key}</code>
    {hint && <small id={hintId}>{hint}</small>}
    {field.rule.kind === "forwardedPortSource" && draft.text !== "configured" &&
      <small>Use a selected tunnel interface with VPN Guard set to Block. Disable automatic mapping and clear its initial requirement and external IP override. Both listeners will wait for one assigned port. Saved TCP and UDP values stay unchanged.</small>}
    <label class="check"><input class="form-check-input" type="checkbox" checked={draft.mode === "default"}
      aria-label={`Use default for ${label}`} onInput={(event) => props.onChange(event.currentTarget.checked
        ? { mode: "default", text: settingText(field.defaultValue), unset: field.defaultValue === null }
        : { ...draft, mode: "custom" })} />Use default</label>
    {field.nullable && draft.mode === "custom" && <label class="check"><input class="form-check-input" type="checkbox" checked={draft.unset}
      aria-label={`Not set for ${label}`} onInput={(event) => props.onChange({ ...draft, unset: event.currentTarget.checked })} />{field.rule.kind === "integer" ? "Automatic" : "Not set"}</label>}
    {field.rule.kind === "boolean" ? <label class="check"><input class="form-check-input" type="checkbox" aria-label={label} aria-describedby={hintId}
      disabled={disabled} checked={draft.text === "true"} onInput={(event) => change(String(event.currentTarget.checked))} />Enabled</label>
      : list ? <label><span>{label}</span><textarea class="form-control" aria-label={label} aria-describedby={hintId} disabled={disabled} value={draft.text}
        onInput={(event) => change(event.currentTarget.value)} /><small>One value per line, in order.</small></label>
      : values.length ? <label><span>{label}</span><select class="form-select" aria-label={label} disabled={disabled} value={draft.text}
        onChange={(event) => change(event.currentTarget.value)}>{values.map((value) => <option value={value} key={value}>{valueLabel(value)}</option>)}</select></label>
      : <label><span>{label}</span><input class="form-control" aria-label={label} aria-describedby={hintId} aria-invalid={props.error ? "true" : "false"}
        inputMode={field.rule.kind === "integer" ? "numeric" : "text"} disabled={disabled} value={draft.text} onInput={(event) => change(event.currentTarget.value)} /></label>}
    {props.tcpPort !== undefined && <button type="button" class="btn" disabled={props.busy || props.tcpPort === null}
      onClick={() => { if (props.tcpPort) props.onChange({ mode: "custom", text: props.tcpPort, unset: false }); }}>
      Copy TCP port to UDP
    </button>}
    <small>Default: {valueLabel(field.defaultValue)}{field.unit !== "none" && !volumeReserve && ` · ${field.unit}`}</small>
    {JSON.stringify(props.running) !== JSON.stringify(props.saved) && <small>Running: {valueLabel(props.running)}</small>}
    {props.error && <span class="field-error" role="alert">{props.error}</span>}
  </fieldset>;
}

function displayValue(value: SettingsValue): string {
  return value === null ? "Not set" : Array.isArray(value) ? value.join(", ") || "Empty list" : String(value) || "Empty";
}
