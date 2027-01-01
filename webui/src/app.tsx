import { LibraryView } from "./libraryFiles";
import type { ComponentChildren } from "preact";
import { AppIdentity } from "./AppIdentity";
import { useSearchDownloads } from "./searchDownloads";
import { readCategoryNames } from "./categoryPages";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { type Appearance } from "./appearance";
import {
  Activity,
  Ellipsis,
  FolderTree,
  Gauge,
  KeyRound,
  ListChecks,
  Lock,
  LogOut,
  Network,
  RefreshCw,
  Search,
  Server,
  Settings,
  Share2,
  Shield,
  SunMoon,
  Unlock,
  UploadCloud,
  Users,
  FileText,
  Download
} from "lucide-preact";
import {
  AppInfo,
  SettingsSnapshot,
  IpFilterStatus,
  KadStatus,
  LogRecord,
  NatStatus,
  NetworkStatus,
  Page,
  RestClient,
  RestError,
  RuntimeDiagnostics,
  SearchItem,
  SearchResult,
  CursorPage,
  LibraryScan,
  SharedFileIgnores,
  SettingsSurface,
  Snapshot,
  Stats,
  DownloadSummary,
  DownloadEvent,
  DownloadEventRuntimeDiagnostics,
  VpnGuardStatus
} from "./api";
import { errorMessage, formatKiBRate, kadConnectionLabel } from "./format";
import {
  type Tab,
  pathForRoute,
  routeFromPathname
} from "./routes";
import {
  CategoriesView,
  DiagnosticsView,
  FriendsView,
  KadView,
  LogsView,
  NetworkHealthView,
  OperationCancelledError,
  Overview,
  SearchView,
  ServersView,
  SharingView,
  DownloadsView,
  UploadsView,
  type ActionNotice,
  type EventStreamStatus,
  type LinkAttempt,
  type SearchViewProps
} from "./views";
import { UpdateWarning } from "./components";
import { PeerDownloads } from "./peerDownloads";
import "@tabler/core/dist/css/tabler.min.css";
import "./styles.css";
import { SettingsView, canReloadIpFilter, focusSettingsSection, type SettingsStatusCard } from "./settings";
import { useBrowserRoute } from "./useBrowserRoute";
import { PageVisible, useDownloadInvalidation, usePageVisible, useRefreshRead } from "./useRefreshRead";

const API_KEY_STORAGE = "emulebb.webui.apiKey";
// Only Logs uses log records. Snapshots require a positive log limit.
const SNAPSHOT_LOG_LIMIT = 1;
const LOG_LIMIT = 300;
const SEARCH_RESULT_PAGE_SIZE = 100;
const REFRESH_INTERVAL_MS = 10_000;
const EVENT_STREAM_RETRY_MS = 3000;
const PHONE_PRIMARY_TABS: readonly Tab[] = ["downloads", "search", "library"];
const appearanceChoices = [
  { preference: "system", label: "System" },
  { preference: "light", label: "Light" },
  { preference: "dark", label: "Dark" }
] as const;

type AuthenticationState = "checking" | "authenticated" | "unauthenticated";

const client = new RestClient();

const settingsSectionTabs: Record<string, Tab> = {
  libraryRoots: "sharing",
  categories: "categories",
  servers: "servers",
  kad: "kad",
  diagnostics: "diagnostics",
  storage: "diagnostics",
  logs: "logs",
  network: "network",
  nat: "settings",
  ipFilter: "settings",
  vpnGuard: "settings"
};

const pollingEventStreamStatus: EventStreamStatus = {
  mode: "polling",
  enabled: false,
  connected: false,
  reconnectAttempts: 0,
  pollIntervalMs: REFRESH_INTERVAL_MS,
  retryIntervalMs: EVENT_STREAM_RETRY_MS
};

// Never put a link, a filename or server error text on the signed-out screen.
function interruptedLinks(attempt: LinkAttempt | null): string {
  if (!attempt || attempt.controller.signal.aborted) return "";
  const { position, total } = attempt;
  const check = `Session expired. After signing in, check link ${position} of ${total} in Downloads before trying again.`;
  if (position === total) return check;
  return position + 1 === total
    ? `${check} Link ${total} was not attempted.`
    : `${check} Links ${position + 1}–${total} were not attempted.`;
}

export function App({ appearance }: { appearance: Appearance }) {
  const [appearancePreference, setAppearancePreference] = useState(appearance.getPreference);
  const [appearanceOpen, setAppearanceOpen] = useState(false);
  const appearanceControl = useRef<HTMLDivElement>(null);
  const appearanceButton = useRef<HTMLButtonElement>(null);
  const [mobileMenuExpanded, setMobileMenuExpanded] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const phoneTools = useRef<HTMLElement>(null);
  useEffect(() => appearance.subscribe(setAppearancePreference), [appearance]);
  useLayoutEffect(() => {
    const control = appearanceControl.current;
    if (!appearanceOpen || !control) return;
    const ownerDocument = control.ownerDocument;
    const dismissOutside = (event: PointerEvent) => {
      if (event.target instanceof Node && !control.contains(event.target)) setAppearanceOpen(false);
    };
    const dismissEscape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      setAppearanceOpen(false);
      appearanceButton.current?.focus();
    };
    ownerDocument.addEventListener("pointerdown", dismissOutside, true);
    ownerDocument.addEventListener("keydown", dismissEscape, true);
    return () => {
      ownerDocument.removeEventListener("pointerdown", dismissOutside, true);
      ownerDocument.removeEventListener("keydown", dismissEscape, true);
    };
  }, [appearanceOpen]);
  useLayoutEffect(() => {
    if (!mobileMenuExpanded) return;
    const ownerDocument = menuButton.current?.ownerDocument;
    if (!ownerDocument) return;
    // WHY: Capture Escape immediately, including body focus and controls that consume bubbling key events.
    const close = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMobileMenuExpanded(false);
        menuButton.current?.focus();
      }
    };
    const closeOutside = (event: PointerEvent) => {
      if (event.target instanceof Node
        && !phoneTools.current?.contains(event.target)
        && !menuButton.current?.contains(event.target)) setMobileMenuExpanded(false);
    };
    ownerDocument.addEventListener("keydown", close, true);
    ownerDocument.addEventListener("pointerdown", closeOutside, true);
    return () => {
      ownerDocument.removeEventListener("keydown", close, true);
      ownerDocument.removeEventListener("pointerdown", closeOutside, true);
    };
  }, [mobileMenuExpanded]);
  useEffect(() => {
    const mobile = window.matchMedia("(max-width: 639px)");
    const reset = (event: MediaQueryListEvent) => { if (!event.matches) setMobileMenuExpanded(false); };
    mobile.addEventListener("change", reset);
    return () => mobile.removeEventListener("change", reset);
  }, []);
  const [apiKey, setApiKey] = useState(readStoredApiKey);
  const [apiKeyInput, setApiKeyInput] = useState(apiKey);
  const [authState, setAuthState] = useState<AuthenticationState>("checking");
  const [authError, setAuthError] = useState("");
  const [authAttempt, setAuthAttempt] = useState(0);
  const [storageWarning, setStorageWarning] = useState("");
  const linkAttempt = useRef<LinkAttempt | null>(null);
  const [linkWarning, setLinkWarning] = useState("");
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [downloadPreview, setDownloadPreview] = useState<DownloadSummary[] | null>(null);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [capabilities, setCapabilities] = useState<unknown>(null);
  const [runtimeDiagnostics, setRuntimeDiagnostics] = useState<RuntimeDiagnostics | null>(null);
  const [networkStatus, setNetworkStatus] = useState<NetworkStatus | null>(null);
  const [natStatus, setNatStatus] = useState<NatStatus | null>(null);
  const [ipFilterStatus, setIpFilterStatus] = useState<IpFilterStatus | null>(null);
  const ipFilterReload = useRef<AbortSignal | null>(null);
  const [ipFilterReloading, setIpFilterReloading] = useState(false);
  const [vpnGuardStatus, setVpnGuardStatus] = useState<VpnGuardStatus | null>(null);
  const [settingsStatusErrors, setSettingsStatusErrors] = useState<Partial<Record<SettingsStatusCard, string>>>({});
  const settingsStatusRevision = useRef({ network: 0, nat: 0, vpnGuard: 0, ipFilter: 0 });
  const [settings, setSettings] = useState<SettingsSnapshot | null>(null);
  const [settingsSurface, setSettingsSurface] = useState<SettingsSurface | null>(null);
  const [settingsReadError, setSettingsReadError] = useState("");
  const [settingsSectionTarget, setSettingsSectionTarget] = useState<string | null>(null);
  const [categories, setCategories] = useState<string[]>([]);
  const [libraryScan, setLibraryScan] = useState<LibraryScan | null>(null);
  const [libraryScanError, setLibraryScanError] = useState("");
  const [sharedFileIgnores, setSharedFileIgnores] = useState<SharedFileIgnores | null>(null);
  const [logs, setLogs] = useState<LogRecord[]>([]);
  const [searches, setSearches] = useState<SearchItem[]>([]);
  const [selectedSearch, setSelectedSearch] = useState<SearchItem | null>(null);
  const [searchPage, setSearchPage] = useState<{ searchId: string; cursor: string | null }>({ searchId: "", cursor: null });
  const [searchResults, setSearchResults] = useState<{ searchId: string; key: string; page: CursorPage<SearchResult> } | null>(null);
  const [searchError, setSearchError] = useState<{ key: string; message: string } | null>(null);
  const [searchSessionsError, setSearchSessionsError] = useState("");
  const [searchSessionCursor, setSearchSessionCursor] = useState<string | null>(null);
  const [searchSessionNextCursor, setSearchSessionNextCursor] = useState<string | null>(null);
  const [searchSort, setSearchSort] = useState("sources");
  const [searchOrder, setSearchOrder] = useState("desc");
  const [notice, setNotice] = useState<ActionNotice | null>(null);
  const message = notice?.text ?? "";
  const setMessage = useCallback((text: string) => setNotice(text ? { text } : null), []);
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 5000);
    return () => window.clearTimeout(timer);
  }, [notice]);
  const [error, setError] = useState("");
  const [refreshError, setRefreshError] = useState("");
  const [previewError, setPreviewError] = useState("");
  const snapshotUpdatedAt = useRef<Date | null>(null);
  const [supportingReadError, setSupportingReadError] = useState("");
  const [refreshGeneration, setRefreshGeneration] = useState(0);
  const [eventStreamStatus, setEventStreamStatus] = useState<EventStreamStatus>(pollingEventStreamStatus);
  const session = useRef(new AbortController());
  const sessionSignal = session.current.signal;
  const searchDownloads = useSearchDownloads();

  const resetProtectedState = useCallback(() => {
    setSnapshot(null);
    snapshotUpdatedAt.current = null;
    setLibraryScanError("");
    setDownloadPreview(null);
    setAppInfo(null);
    setCapabilities(null);
    setRuntimeDiagnostics(null);
    setNetworkStatus(null);
    setNatStatus(null);
    setIpFilterStatus(null);
    ipFilterReload.current = null;
    setIpFilterReloading(false);
    setVpnGuardStatus(null);
    setSettingsStatusErrors({});
    setSettings(null);
    setSettingsSurface(null);
    setSettingsReadError("");
    setCategories([]);
    setLibraryScan(null);
    setSharedFileIgnores(null);
    setLogs([]);
    setSearches([]);
    setSearchResults(null);
    setSearchError(null);
    setSearchSessionsError("");
    setRefreshError("");
    setPreviewError("");
    setSupportingReadError("");
    setSearchSessionCursor(null);
    setSearchSessionNextCursor(null);
    setSelectedSearch(null);
    setSearchPage({ searchId: "", cursor: null });
    setSearchSort("sources");
    setSearchOrder("desc");
  }, []);

  const closeMenus = useCallback(() => {
    setMobileMenuExpanded(false);
    setAppearanceOpen(false);
  }, []);
  const onNavigate = useCallback(() => {
    closeMenus();
    setSettingsSectionTarget(null);
    setSupportingReadError("");
  }, [closeMenus]);
  const { route, navigate, registerSettingsDraft } = useBrowserRoute(onNavigate, closeMenus);
  const navigateToTab = useCallback((tab: Tab) => navigate({ tab }), [navigate]);

  const navigateToSearch = useCallback((searchId: string, replace = false) => {
    const suffix = replace ? window.location.search + window.location.hash : undefined;
    navigate({ tab: "search", searchId }, replace, suffix);
  }, [navigate]);

  const tab = route.tab;
  const needsRecentSearch = !route.searchId;
  const selectedSearchCursor = route.searchId === searchPage.searchId ? searchPage.cursor : null;
  const searchResultKey = JSON.stringify([route.searchId, selectedSearchCursor, searchSort, searchOrder]);

  useEffect(() => {
    let cancelled = false;
    const authenticate = async () => {
      client.setApiKey(apiKey);
      setError("");
      if (!apiKey) {
        resetProtectedState();
        setAuthState("unauthenticated");
        setAuthError("Enter the API key printed by emulebb-rust when the daemon starts.");
        return;
      }

      setAuthState("checking");
      setAuthError("");
      try {
        const [nextAppInfo, nextCapabilities] = await Promise.all([
          client.get<AppInfo>("app"),
          client.get<unknown>("capabilities")
        ]);
        if (!cancelled) {
          setAppInfo(nextAppInfo);
          setCapabilities(nextCapabilities);
          const authenticated = session.current.signal;
          client.setApiKey(apiKey, () => {
            if (cancelled || authenticated.aborted) return;
            // Another request can lose the session while a create is outstanding.
            const warning = interruptedLinks(linkAttempt.current);
            logOut();
            setLinkWarning(warning);
          });
          setAuthState("authenticated");
          setMessage(authAttempt > 0 ? "API key verified" : "");
        }
      } catch (caught) {
        if (!cancelled) {
          resetProtectedState();
          setAuthState("unauthenticated");
          setAuthError(`Could not authenticate with the local daemon: ${errorMessage(caught)}`);
        }
      }
    };
    void authenticate();
    return () => {
      cancelled = true;
      client.setApiKey("");
    };
  }, [apiKey, authAttempt, resetProtectedState]);

  const visible = usePageVisible();
  const reading = visible && authState === "authenticated";
  const showsPreview = !route.notFound && (tab === "overview" || tab === "network");
  const downloadTarget = !reading || route.notFound ? null : showsPreview ? "preview" : tab === "downloads" ? "downloads" : null;
  const { generation: downloadGeneration, invalidate, refreshNow } =
    useDownloadInvalidation(downloadTarget, REFRESH_INTERVAL_MS, sessionSignal);

  const refresh = useCallback(() => {
    setRefreshGeneration((value) => value + 1);
    refreshNow();
  }, [refreshNow]);

  const readSnapshot = useCallback(async (signal: AbortSignal) => {
    try {
      const next = await client.get<Snapshot>(`snapshot?limit=${SNAPSHOT_LOG_LIMIT}`, signal);
      if (signal.aborted) return;
      setSnapshot(next);
      snapshotUpdatedAt.current = new Date();
      setAppInfo((current) => current ?? next.app ?? null);
      setRefreshError("");
    } catch (caught) {
      if (signal.aborted) return;
      const lastUpdate = snapshotUpdatedAt.current;
      const failure = errorMessage(caught);
      setRefreshError(lastUpdate
        ? `Dashboard: ${failure}. Last dashboard update at ${lastUpdate.toLocaleTimeString()}`
        : `Dashboard: ${failure}`);
    }
  }, []);
  useRefreshRead(reading ? readSnapshot : null, refreshGeneration);

  const readPreview = useCallback(async (signal: AbortSignal) => {
    try {
      const result = await client.getPage<DownloadSummary>("downloads?view=all&limit=12", signal);
      if (signal.aborted) return;
      setDownloadPreview(result.data);
      setPreviewError("");
    } catch (caught) {
      if (!signal.aborted) setPreviewError(errorMessage(caught));
    }
  }, []);
  useRefreshRead(downloadTarget === "preview" ? readPreview : null, downloadGeneration);

  const readLibraryScan = useCallback(async (signal: AbortSignal) => {
    try {
      const scan = await client.get<LibraryScan>("library/scan", signal);
      if (!signal.aborted) {
        setLibraryScan(scan);
        setLibraryScanError("");
      }
    } catch (caught) {
      if (!signal.aborted) setLibraryScanError(`Library scan: ${errorMessage(caught)}`);
    }
  }, []);
  const showsLibraryScan = !route.notFound && (tab === "overview" || tab === "sharing");
  useRefreshRead(reading && showsLibraryScan ? readLibraryScan : null, refreshGeneration);

  useEffect(() => {
    if (!reading) return;
    const timer = window.setInterval(() => {
      if (!document.hidden && !sessionSignal.aborted) setRefreshGeneration((value) => value + 1);
    }, REFRESH_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [reading, sessionSignal]);

  const readCategories = useCallback(async (signal: AbortSignal) => {
    try {
      const names = await readCategoryNames(client, signal);
      if (!signal.aborted) {
        setCategories(names);
        setSupportingReadError("");
      }
    } catch (caught) {
      if (!signal.aborted) setSupportingReadError(errorMessage(caught));
    }
  }, []);
  const [peerCategoryDemand, setPeerCategoryDemand] = useState(false);
  const showsCategorySelectors = !route.notFound && (tab === "downloads" || tab === "search" || peerCategoryDemand);
  useRefreshRead(reading && showsCategorySelectors ? readCategories : null, refreshGeneration);

  const supportingTab = tab === "sharing" || tab === "diagnostics" || tab === "logs" ? tab : null;
  const readSupporting = useCallback(async (signal: AbortSignal) => {
    try {
      if (supportingTab === "sharing") {
        const ignores = await client.get<SharedFileIgnores>("library/ignores", signal);
        if (signal.aborted) return;
        setSharedFileIgnores(ignores);
      } else if (supportingTab === "diagnostics") {
        // Keep the refresh in flight until both reads settle, even if one fails early.
        const [runtime, events] = await Promise.allSettled([
          client.get<RuntimeDiagnostics>("diagnostics", signal),
          client.get<DownloadEventRuntimeDiagnostics>("events/status", signal)
        ]);
        if (signal.aborted) return;
        if (runtime.status === "rejected") throw runtime.reason;
        if (events.status === "rejected") throw events.reason;
        setRuntimeDiagnostics({ ...runtime.value, downloadEvents: events.value });
      } else if (supportingTab === "logs") {
        const page = await client.get<Page<LogRecord> | LogRecord[]>(`logs?limit=${LOG_LIMIT}`, signal);
        if (signal.aborted) return;
        setLogs(Array.isArray(page) ? page : page.items ?? []);
      }
      setSupportingReadError("");
    } catch (caught) {
      if (!signal.aborted) setSupportingReadError(errorMessage(caught));
    }
  }, [supportingTab]);
  useRefreshRead(reading && !route.notFound && supportingTab ? readSupporting : null, refreshGeneration);

  const readsSettings = tab === "settings" || tab === "network";
  useEffect(() => {
    if (authState !== "authenticated" || sessionSignal.aborted || !readsSettings) {
      return;
    }
    let cancelled = false;
    const loadSettings = async () => {
      try {
        const [nextSettings, nextSettingsSurface] = await Promise.all([
          client.getSettings(sessionSignal),
          client.get<SettingsSurface>("settings/surface", sessionSignal)
        ]);
        if (!cancelled && !sessionSignal.aborted) {
          setSettingsReadError("");
          setSettings(nextSettings);
          setSettingsSurface(nextSettingsSurface);
        }
      } catch (caught) {
        if (!cancelled && !sessionSignal.aborted) {
          setSettingsReadError(errorMessage(caught));
        }
      }
    };
    void loadSettings();
    return () => {
      cancelled = true;
    };
  }, [readsSettings, authState, sessionSignal]);

  useEffect(() => {
    if (authState !== "authenticated" || sessionSignal.aborted || tab !== "settings") return;
    let cancelled = false;
    const readStatus = async <T,>(card: SettingsStatusCard, path: string, publish: (value: T) => void) => {
      const revision = settingsStatusRevision.current[card];
      const isCurrent = () => !cancelled && !sessionSignal.aborted && settingsStatusRevision.current[card] === revision;
      try {
        const status = await client.get<T>(path, sessionSignal);
        if (!isCurrent()) return;
        publish(status);
        setSettingsStatusErrors((current) => ({ ...current, [card]: "" }));
      } catch (caught) {
        if (isCurrent()) setSettingsStatusErrors((current) => ({ ...current, [card]: errorMessage(caught) }));
      }
    };
    void readStatus<NetworkStatus>("network", "network", setNetworkStatus);
    void readStatus<NatStatus>("nat", "nat", setNatStatus);
    void readStatus<VpnGuardStatus>("vpnGuard", "vpn-guard", setVpnGuardStatus);
    void readStatus<IpFilterStatus>("ipFilter", "ip-filter", setIpFilterStatus);
    return () => { cancelled = true; };
  }, [tab, authState, sessionSignal]);

  const forgetSearch = useCallback((searchId: string) => {
    setSearches((current) => current.filter((search) => search.id !== searchId));
    setSelectedSearch((current) => current?.id === searchId ? null : current);
    setSearchResults((current) => current?.searchId === searchId ? null : current);
  }, []);

  const readSearchSessions = useCallback(async (signal: AbortSignal) => {
    const query = new URLSearchParams({ limit: "100" });
    if (searchSessionCursor) query.set("cursor", searchSessionCursor);
    try {
      const collection = await client.getPage<SearchItem>(`searches?${query}`, signal);
      if (signal.aborted || sessionSignal.aborted) return;
      setSearches(collection.data);
      setSearchSessionNextCursor(collection.meta.nextCursor);
      setSearchSessionsError("");
      if (needsRecentSearch && collection.data[0]) navigateToSearch(collection.data[0].id, true);
    } catch (caught) {
      if (!signal.aborted && !sessionSignal.aborted) setSearchSessionsError(errorMessage(caught));
    }
  }, [needsRecentSearch, searchSessionCursor, navigateToSearch, sessionSignal]);

  const readSearchResults = useCallback(async (signal: AbortSignal) => {
    const searchId = route.searchId;
    if (!searchId) return;
    const path = `searches/${searchId}`;
    const query = new URLSearchParams({ limit: String(SEARCH_RESULT_PAGE_SIZE), sort: searchSort, order: searchOrder });
    if (selectedSearchCursor) query.set("cursor", selectedSearchCursor);
    const [search, results] = await Promise.allSettled([
      client.get<SearchItem>(path, signal),
      client.getPage<SearchResult>(`${path}/results?${query}`, signal)
    ]);
    if (signal.aborted || sessionSignal.aborted) return;
    if (search.status === "rejected" && search.reason instanceof RestError && search.reason.status === 404) {
      // WHY: the header owns session existence even if the parallel page read succeeded.
      forgetSearch(searchId);
      setSearchError({ key: searchResultKey, message: errorMessage(search.reason) });
      return;
    }
    if (search.status === "fulfilled") setSelectedSearch(search.value);
    if (results.status === "fulfilled") setSearchResults({ searchId, key: searchResultKey, page: results.value });
    const failure = [search, results].find((result) => result.status === "rejected");
    setSearchError(failure ? { key: searchResultKey, message: errorMessage(failure.reason) } : null);
  }, [route.searchId, searchSort, searchOrder, selectedSearchCursor, searchResultKey, sessionSignal, forgetSearch]);

  const searchActive = reading && tab === "search";
  useRefreshRead(searchActive ? readSearchSessions : null, refreshGeneration);
  useRefreshRead(searchActive ? readSearchResults : null, refreshGeneration);

  const downloadSseEnabled = supportsDownloadSse(appInfo) || supportsDownloadSse(capabilities);

  const diagnosticsVisible = reading && !route.notFound && tab === "diagnostics";
  const watchDownloads = downloadTarget !== null || diagnosticsVisible;

  useLayoutEffect(() => {
    if (!watchDownloads || !downloadSseEnabled || sessionSignal.aborted) {
      setEventStreamStatus(pollingEventStreamStatus);
      return;
    }
    const controller = new AbortController();
    let closed = false;
    let lastEventId: string | undefined;
    let epoch: string | undefined;
    let reconnectAttempts = 0;
    if (diagnosticsVisible) setEventStreamStatus({
      mode: "connecting",
      enabled: true,
      connected: false,
      reconnectAttempts: 0,
      pollIntervalMs: REFRESH_INTERVAL_MS,
      retryIntervalMs: EVENT_STREAM_RETRY_MS
    });

    const runStream = async () => {
      while (!closed && !sessionSignal.aborted) {
        try {
          if (diagnosticsVisible) setEventStreamStatus((status) => ({
            ...status,
            mode: status.lastEventAt ? "reconnecting" : "connecting",
            enabled: true,
            connected: false,
            reconnectAttempts,
            pollIntervalMs: REFRESH_INTERVAL_MS,
            retryIntervalMs: EVENT_STREAM_RETRY_MS
          }));
          await client.streamDownloadEvents((event: DownloadEvent, cursor?: string) => {
            if (closed || sessionSignal.aborted || controller.signal.aborted || document.hidden) return;
            // The initial baseline is covered by the visible read. Treat cursors
            // as opaque, including IDs outside the exact JavaScript integer range.
            const initial = event.type === "sync.reset" && event.reason === "initial";
            const repeatedBaseline = event.epoch === epoch && cursor !== undefined && cursor === lastEventId;
            if (!initial || (epoch !== undefined && !repeatedBaseline)) invalidate();
            epoch = event.epoch;
            lastEventId = cursor ?? lastEventId;
            if (diagnosticsVisible) setEventStreamStatus({
              mode: "streaming",
              enabled: true,
              connected: true,
              lastEventId,
              lastEventType: event.type,
              lastEventAt: new Date().toISOString(),
              reconnectAttempts,
              pollIntervalMs: REFRESH_INTERVAL_MS,
              retryIntervalMs: EVENT_STREAM_RETRY_MS
            });
          }, { signal: controller.signal, lastEventId });
          if (!closed && !sessionSignal.aborted && !controller.signal.aborted) {
            if (diagnosticsVisible) setEventStreamStatus((status) => ({
              ...status,
              mode: "reconnecting",
              enabled: true,
              connected: false,
              reconnectAttempts,
              pollIntervalMs: REFRESH_INTERVAL_MS,
              retryIntervalMs: EVENT_STREAM_RETRY_MS
            }));
          }
        } catch (streamError) {
          if (closed || sessionSignal.aborted || controller.signal.aborted) {
            return;
          }
          reconnectAttempts += 1;
          if (diagnosticsVisible) setEventStreamStatus((status) => ({
            ...status,
            mode: "reconnecting",
            enabled: true,
            connected: false,
            reconnectAttempts,
            lastError: errorMessage(streamError),
            pollIntervalMs: REFRESH_INTERVAL_MS,
            retryIntervalMs: EVENT_STREAM_RETRY_MS
          }));
        }
        await delayWithAbort(EVENT_STREAM_RETRY_MS, controller.signal);
      }
    };

    void runStream();
    return () => {
      closed = true;
      controller.abort();
    };
  }, [apiKey, watchDownloads, diagnosticsVisible, downloadSseEnabled, sessionSignal, invalidate]);

  const resetSession = () => {
    session.current.abort();
    linkAttempt.current?.controller.abort();
    linkAttempt.current = null;
    setLinkWarning("");
    session.current = new AbortController();
    searchDownloads.reset();
    setAuthState("checking");
    resetProtectedState();
  };

  const saveApiKey = () => {
    const next = apiKeyInput.trim();
    resetSession();
    setMessage("");
    setError("");
    setStorageWarning(storeApiKey(next) ? "" : "Browser storage is unavailable; this key will only last for the current page.");
    setApiKey(next);
    setAuthAttempt((value) => value + 1);
  };

  const logOut = () => {
    resetSession();
    setAppearanceOpen(false);
    setMobileMenuExpanded(false);
    removeStoredApiKey();
    setApiKey("");
    setApiKeyInput("");
    setStorageWarning("");
    setMessage("");
    setAuthAttempt((value) => value + 1);
  };

  const run = async <T,>(
    operation: () => Promise<T>,
    success: string | ((result: T) => ActionNotice),
    options: { refresh?: boolean } = {}
  ) => {
    const signal = session.current.signal;
    setError("");
    setMessage("");
    try {
      const result = await operation();
      if (signal.aborted) return;
      if (typeof success === "string") setMessage(success);
      else setNotice(success(result));
      if (options.refresh !== false) {
        refresh();
      }
    } catch (caught) {
      if (signal.aborted || caught instanceof OperationCancelledError) {
        return;
      }
      setError(errorMessage(caught));
      // Re-read the active view once. Only the operator may resubmit a write.
      if (caught instanceof RestError && typeof caught.recovery === "string") refresh();
    }
  };

  const runStatusAction = <T,>(
    card: SettingsStatusCard, path: string, publish: (value: T) => void, success: string | ((status: T) => ActionNotice)
  ) => {
    if (sessionSignal.aborted) return;
    const revision = ++settingsStatusRevision.current[card];
    const isCurrent = () => !sessionSignal.aborted && settingsStatusRevision.current[card] === revision;
    return run(async () => {
      let status: T;
      try {
        status = await client.post<T>(path, undefined, sessionSignal);
      } catch (caught) {
        if (!isCurrent()) throw new OperationCancelledError();
        throw caught;
      }
      if (!isCurrent()) throw new OperationCancelledError();
      // WHY: A tab re-entry may have started a status read while this action was pending.
      ++settingsStatusRevision.current[card];
      publish(status);
      setSettingsStatusErrors((current) => ({ ...current, [card]: "" }));
      return status;
    }, success, { refresh: false });
  };

  const reloadIpFilter = async () => {
    // WHY: A second click can arrive before the button disables or after Settings remounts.
    if (sessionSignal.aborted || ipFilterReload.current === sessionSignal || !canReloadIpFilter(ipFilterStatus)) return;
    ipFilterReload.current = sessionSignal;
    setIpFilterReloading(true);
    try {
      await runStatusAction<IpFilterStatus>("ipFilter", "ip-filter/operations/reload", setIpFilterStatus, (status) =>
        canReloadIpFilter(status)
          ? { text: "IP filter reloaded" }
          : { text: "IP filter reload skipped. No active file is available.", tone: "warning" });
    } finally {
      if (ipFilterReload.current === sessionSignal) {
        ipFilterReload.current = null;
        setIpFilterReloading(false);
      }
    }
  };

  const stats: Partial<Stats> = snapshot?.status?.stats ?? {};
  // Mark a stalled poll even before its request rejects. The existing refresh
  // cadence also renders while an earlier snapshot read is still outstanding.
  const snapshotStale = snapshot !== null && (Boolean(refreshError) || !visible ||
    (snapshotUpdatedAt.current !== null && Date.now() - snapshotUpdatedAt.current.getTime() >= 2 * REFRESH_INTERVAL_MS));
  const freshnessWarning = [
    showsLibraryScan && (snapshotStale || refreshError) && (snapshot ? "Dashboard data is stale." : "Dashboard unavailable."),
    showsLibraryScan && libraryScanError && (libraryScan ? "Library scan data is stale." : "Library scan unavailable."),
    tab === "sharing" && supportingReadError && (sharedFileIgnores ? "Share ignores are stale." : "Share ignores unavailable."),
    showsPreview && previewError && (downloadPreview ? "Recent downloads are stale." : "Recent downloads unavailable.")
  ].filter(Boolean).join(" ");
  const kad: KadStatus = snapshot?.kad ?? {};
  const serverStatus = snapshot?.status?.servers;
  const serverConnected = Boolean(serverStatus?.connected);
  const serverConnecting = Boolean(serverStatus?.connecting);
  const serverIdState = serverConnected ? serverStatus?.ed2kIdState ?? "unknown" : "unknown";
  const serverConnectionLabel = serverConnected
    ? serverIdState === "high"
      ? "HighID"
      : serverIdState === "low"
        ? "LowID"
        : "Connected"
    : serverConnecting
      ? "Connecting"
      : "Disconnected";
  const serverConnectionStyle = serverIdState === "high"
    ? "connected"
    : serverIdState === "low" || serverConnecting
      ? "warning"
      : serverConnected
        ? undefined
        : "disconnected";
  const unfinishedDownloads = snapshot?.downloads?.unfinished ?? 0;
  const downloadRate = stats.downloadSpeedKiBps == null ? "n/a" : formatKiBRate(stats.downloadSpeedKiBps);
  const uploadRate = stats.uploadSpeedKiBps == null ? "n/a" : formatKiBRate(stats.uploadSpeedKiBps);
  useEffect(() => {
    const original = document.title;
    if (authState !== "authenticated" || !snapshot) return;
    document.title = snapshotStale ? `Stale rates | ${original}` : `↓ ${downloadRate} · ↑ ${uploadRate} (30 s) | ${original}`;
    return () => { document.title = original; };
  }, [authState, Boolean(snapshot), snapshotStale, downloadRate, uploadRate]);
  const kadStatus = kadConnectionLabel(kad);

  const tabs: { tab: Tab; label: string; icon: ComponentChildren; value?: string; state?: TabStatus }[] = [
    { tab: "overview", label: "Dashboard", icon: <Activity size={16} /> },
    { tab: "kad", label: "Kad", icon: <Shield size={16} />, value: snapshot ? kadStatus : undefined, state: snapshot ? kad.blockedByVpnGuard ? "warning" : kad.connected ? "connected" : kad.running ? "warning" : "disconnected" : undefined },
    { tab: "servers", label: "Servers", icon: <Server size={16} />, value: snapshot ? serverConnectionLabel : undefined, state: snapshot ? serverConnectionStyle : undefined },
    { tab: "search", label: "Search", icon: <Search size={16} />, value: selectedSearch ? `${selectedSearch.resultCount.toLocaleString()} results` : undefined },
    { tab: "downloads", label: "Downloads", icon: <Download size={16} />, value: snapshot?.downloads ? `${unfinishedDownloads.toLocaleString()} unfinished` : undefined },
    { tab: "uploads", label: "Uploads", icon: <UploadCloud size={16} />, value: snapshotStale ? "Stale" : typeof stats.activeUploads === "number" ? `${stats.activeUploads.toLocaleString()} active` : undefined },
    { tab: "library", label: "Library", icon: <Share2 size={16} />, value: typeof stats.sharedFiles === "number" ? `${stats.sharedFiles.toLocaleString()} shared` : undefined },
    { tab: "sharing", label: "Sharing", icon: <FolderTree size={16} /> },
    { tab: "categories", label: "Categories", icon: <ListChecks size={16} /> },
    { tab: "friends", label: "Peers", icon: <Users size={16} /> },
    { tab: "network", label: "Network", icon: <Network size={16} /> },
    { tab: "settings", label: "Settings", icon: <Settings size={16} /> },
    { tab: "diagnostics", label: "Diagnostics", icon: <Gauge size={16} /> },
    { tab: "logs", label: "Logs", icon: <FileText size={16} /> }
  ];

  const searchProps: SearchViewProps = {
    searches,
    selectedSearch,
    resultPage: searchResults?.key === searchResultKey ? searchResults.page : null,
    readError: (searchError?.key === searchResultKey ? searchError.message : "") || searchSessionsError,
    pendingDownloads: searchDownloads.pending,
    queueDownload: (key, create) => searchDownloads.queue(key, sessionSignal, create),
    resultCursor: selectedSearchCursor,
    sessionCursor: searchSessionCursor,
    sessionNextCursor: searchSessionNextCursor,
    selectSearchSessionsPage: setSearchSessionCursor,
    selectedSearchId: route.searchId,
    categories,
    client,
    run,
    selectSearch: navigateToSearch,
    searchSort,
    searchOrder,
    selectSearchSort: (sort, order) => {
      setSearchSort(sort);
      setSearchOrder(order);
      setSearchPage({ searchId: route.searchId ?? "", cursor: null });
    },
    selectSearchPage: (cursor) => {
      if (route.searchId) setSearchPage({ searchId: route.searchId, cursor });
    },
    onSearchCreated: (search) => {
      if (sessionSignal.aborted) return;
      setSearchSessionCursor(null);
      setSelectedSearch(search);
      setSearchPage({ searchId: search.id, cursor: null });
      navigateToSearch(search.id);
    },
    onSearchDeleted: (searchId) => {
      if (sessionSignal.aborted) return;
      forgetSearch(searchId);
      setSearchPage((current) => current.searchId === searchId ? { searchId: "", cursor: null } : current);
      const current = routeFromPathname(window.location.pathname);
      if (current?.tab === "search" && current.searchId === searchId) {
        navigate({ tab: "search" });
      }
      refresh();
    },
    onSearchesCleared: () => {
      if (sessionSignal.aborted) return;
      const current = routeFromPathname(window.location.pathname);
      if (current?.tab === "search" && current.searchId && current.searchId === route.searchId) {
        forgetSearch(current.searchId);
        setSearchPage({ searchId: "", cursor: null });
        navigate({ tab: "search" }, true);
      }
      // WHY: the clear receipt contains no IDs. Re-read to keep sessions created after the clear.
      setSearchSessionCursor(null);
      setSearchSessionNextCursor(null);
      refresh();
    }
  };
  const downloadsProps = {
    onLinkAttempt: (attempt: LinkAttempt) => {
      if (sessionSignal.aborted) throw new OperationCancelledError();
      linkAttempt.current = attempt;
      return () => {
        if (linkAttempt.current === attempt) linkAttempt.current = null;
      };
    },
    categories, client, run, refreshGeneration: downloadGeneration, downloadId: route.downloadId,
    onSelectDownload: (id: string | null) => navigate({ tab: "downloads", downloadId: id ?? undefined }),
    onDownloadRemoved: (id: string) => {
      if (sessionSignal.aborted) return;
      const current = routeFromPathname(window.location.pathname);
      if (current?.tab === "downloads" && current.downloadId === id) navigate({ tab: "downloads" }, true);
    },
  };
  const authForm = (
    <section class="auth-card card" aria-labelledby="auth-title">
      <div class="card-body">
        <div class="auth-heading">
          <span class="brand-mark"><Lock size={18} /></span>
          <div>
            <h2 id="auth-title">Connect to the local daemon</h2>
            <p>The WebUI stays locked until the API key is verified.</p>
          </div>
        </div>
        {authError && <div class="notice alert alert-danger">{authError}</div>}
        {storageWarning && <div class="notice alert alert-warning">{storageWarning}</div>}
        {linkWarning && <div role="alert" class="notice alert alert-warning">{linkWarning}</div>}
        <form
          class="auth-form"
          onSubmit={(event) => {
            event.preventDefault();
            saveApiKey();
          }}
        >
          <label for="webui-api-key">API key</label>
          <div class="auth-controls">
            <div class="api-key input-icon">
              <span class="input-icon-addon"><KeyRound size={16} /></span>
              <input
                id="webui-api-key"
                class="form-control"
                type="password"
                value={apiKeyInput}
                placeholder="X-API-Key"
                autoComplete="off"
                autofocus
                onInput={(event) => setApiKeyInput(event.currentTarget.value)}
              />
            </div>
            <button type="submit" class="btn btn-primary" disabled={authState === "checking" || !apiKeyInput.trim()}>
              {authState === "checking" ? <RefreshCw size={16} class="spin" /> : <Unlock size={16} />}
              {authState === "checking" ? "Checking…" : "Connect"}
            </button>
          </div>
        </form>
        <p class="auth-help">Use the API key printed beside the WebUI address when emulebb-rust starts.</p>
      </div>
    </section>
  );
  const activeTab = route.notFound ? undefined : tab;
  const phoneTabs = PHONE_PRIMARY_TABS.flatMap((key) => tabs.filter((item) => item.tab === key));
  const phoneToolsTabs = tabs.filter(({ tab }) => !PHONE_PRIMARY_TABS.includes(tab));
  const navigateFromPhone = (nextTab: Tab) => {
    if (navigateToTab(nextTab)) window.scrollTo(0, 0);
  };
  return (
    <div class="page">
      <header class="navbar d-print-none">
        <div class="topbar">
          <AppIdentity app={appInfo ?? snapshot?.app ?? null} />
          {authState === "authenticated" &&
            <nav class="topbar-tabs" aria-label="Primary views">
              {tabs.map((item) => <TabButton key={item.tab} {...item} active={activeTab} navigate={navigateToTab} />)}
            </nav>}
          <div class="header-tools">
            {authState === "authenticated" && snapshot && <div class="header-transfer-rates">
              {snapshotStale ? <span>Stale rates</span> : <>
                <span><Download size={15} aria-hidden="true" /><span class="visually-hidden">Download rate </span>{downloadRate}</span>
                <span><UploadCloud size={15} aria-hidden="true" /><span class="visually-hidden">Recent upload rate </span>{uploadRate} <small>30 s</small></span>
              </>}
            </div>}
            {authState === "authenticated" && <UpdateWarning message={
              refreshError || (showsPreview ? previewError : "") || (showsLibraryScan ? libraryScanError : "") || (tab === "network" ? settingsReadError : "") || supportingReadError
            } />}
            <div class="appearance-control" ref={appearanceControl}>
              <button type="button" class="header-icon" ref={appearanceButton} aria-label="Appearance" title="Appearance"
                aria-expanded={appearanceOpen} aria-controls="appearance-options"
                onClick={() => {
                  setMobileMenuExpanded(false);
                  setAppearanceOpen((open) => !open);
                }}>
                <SunMoon size={17} aria-hidden="true" />
              </button>
              <div id="appearance-options" class="appearance-options" role="group" aria-label="Appearance choices" hidden={!appearanceOpen}>
                {appearanceChoices.map(({ preference, label }) => <button type="button" key={preference}
                  aria-pressed={appearancePreference === preference} onClick={() => {
                    appearance.setPreference(preference);
                    setAppearanceOpen(false);
                    appearanceButton.current?.focus();
                  }}>{label}</button>)}
              </div>
            </div>
            {authState === "authenticated" && <button type="button" class="header-icon" aria-label="Log out" title="Log out" onClick={logOut}>
              <LogOut size={17} aria-hidden="true" />
            </button>}
          </div>
        </div>
      </header>

      <main class="page-wrapper">
        <div class="page-body">
          <div class="container-xl shell">
            {route.notFound ? <section class="panel card not-found">
              <h2>Page not found</h2>
              <a href="/" onClick={(event) => {
                if (event.button === 0 && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
                  event.preventDefault();
                  navigateToTab("overview");
                }
              }}>Overview</a>
            </section> : authState !== "authenticated" && authForm}

            {!route.notFound && authState === "authenticated" && (
              <PeerDownloads client={client} session={sessionSignal} categories={categories} onCategoryDemand={setPeerCategoryDemand}>
              <PageVisible.Provider value={visible}>
                {/* WHY: Keep feedback in a stable sibling so an action cannot remount the active view. */}
                <div class="desktop-action-feedback">
                  {message && <div class={`notice alert alert-${notice?.tone ?? "success"}`} role="status">{message}</div>}
                  {error && <div class="notice alert alert-danger" role="alert">{error}</div>}
                  {freshnessWarning && <div class="notice alert alert-warning">{freshnessWarning}</div>}
                </div>

                {tab === "overview" && (
              <Overview
                snapshot={snapshot}
                stats={stats}
                snapshotStale={snapshotStale}
                transfers={downloadPreview}
                previewFailed={Boolean(previewError)}
                libraryScan={libraryScan}
                kad={kad}
              />
            )}
            {tab === "downloads" && <DownloadsView {...downloadsProps} />}
            {tab === "search" && <SearchView {...searchProps} />}
            {tab === "sharing" && (
              <SharingView
                onOpenRoot={(rootId) => navigate({ tab: "library", rootId })}
                refreshGeneration={refreshGeneration}
                directories={libraryScan}
                ignores={sharedFileIgnores}
                stats={stats}
                sharedFileCount={snapshot?.status?.runtimeDiagnostics?.sharedFileCount}
                client={client}
                run={run}
              />
            )}
            {tab === "library" && (
              <LibraryView
                client={client}
                run={run}
                fileHash={route.fileHash}
                rootId={route.rootId ?? ""}
                onSelectRoot={(rootId) => navigate({ tab: "library", rootId, fileHash: route.fileHash }, true)}
                onSelectFile={(hash) => navigate({ tab: "library", rootId: route.rootId, fileHash: hash ?? undefined })}
              />
            )}
            {tab === "uploads" && <UploadsView refreshGeneration={refreshGeneration} client={client} run={run} />}
            {tab === "network" && (
              <NetworkHealthView
                refreshGeneration={refreshGeneration}
                serverStatus={serverStatus}
                transfers={downloadPreview ?? []}
                kad={kad}
                settings={settings}
                client={client}
              />
            )}
            {tab === "servers" && <ServersView status={snapshot?.status ?? {}} client={client} run={run} />}
            {tab === "kad" && <KadView kad={kad} client={client} run={run} />}
            {tab === "categories" && <CategoriesView client={client} run={run} refreshGeneration={refreshGeneration} />}
            {tab === "friends" && <FriendsView refreshGeneration={refreshGeneration} client={client} run={run} />}
            {tab === "settings" && (
              <SettingsView
                settings={settings}
                surface={settingsSurface}
                networkStatus={networkStatus}
                natStatus={natStatus}
                ipFilterStatus={ipFilterStatus}
                vpnGuardStatus={vpnGuardStatus}
                editorReadError={settingsReadError}
                statusReadErrors={settingsStatusErrors}
                refreshNat={() => runStatusAction<NatStatus>("nat", "nat/operations/refresh", setNatStatus, "NAT refresh completed")}
                probeVpnGuard={() => runStatusAction<VpnGuardStatus>("vpnGuard", "vpn-guard/operations/probe", setVpnGuardStatus, "VPN Guard probe completed")}
                reloadIpFilter={reloadIpFilter}
                ipFilterReloading={ipFilterReloading}
                focusedSection={settingsSectionTarget}
                registerDraft={registerSettingsDraft}
                client={client}
                run={run}
                sessionSignal={sessionSignal}
                onSettingsSaved={(nextSettings) => {
                  if (!sessionSignal.aborted) setSettings(nextSettings);
                }}
                openSection={(name) => {
                  const destination = settingsSectionTabs[name] ?? "settings";
                  if (destination === "settings") focusSettingsSection(name);
                  else if (navigateToTab(destination)) setSettingsSectionTarget(name);
                }}
              />
            )}
            {tab === "diagnostics" && <DiagnosticsView app={appInfo} capabilities={capabilities} runtimeDiagnostics={runtimeDiagnostics} eventStreamStatus={eventStreamStatus} client={client} run={run} focusStorage={settingsSectionTarget === "storage"} />}
                {tab === "logs" && <LogsView logs={logs} client={client} run={run} />}
              </PageVisible.Provider>
              </PeerDownloads>
            )}
          </div>
        </div>
      </main>
      {authState === "authenticated" && <>
        <nav id="phone-tools" class="phone-tools-panel" aria-label="More views" hidden={!mobileMenuExpanded} ref={phoneTools}>
          {phoneToolsTabs.map(({ tab, label, icon }) => (
            <TabButton key={tab} tab={tab} label={label} icon={icon} active={activeTab} navigate={navigateFromPhone} />
          ))}
        </nav>
        <nav class="phone-primary-nav" aria-label="Phone views">
          {phoneTabs.map(({ tab, label, icon }) => (
            <TabButton key={tab} tab={tab} label={label} icon={icon} active={activeTab} navigate={navigateFromPhone} />
          ))}
          <button class={`phone-tools-toggle${activeTab && !PHONE_PRIMARY_TABS.includes(activeTab) ? " active" : ""}`}
            type="button" ref={menuButton} aria-expanded={mobileMenuExpanded} aria-controls="phone-tools"
            onClick={() => {
              setAppearanceOpen(false);
              setMobileMenuExpanded((expanded) => !expanded);
            }}>
            <Ellipsis aria-hidden="true" />More
          </button>
        </nav>
      </>}
    </div>
  );
}

function readStoredApiKey(): string {
  removeLegacyApiKey();
  try {
    return window.sessionStorage.getItem(API_KEY_STORAGE) ?? "";
  } catch {
    return "";
  }
}

function storeApiKey(apiKey: string): boolean {
  removeLegacyApiKey();
  try {
    if (apiKey) {
      window.sessionStorage.setItem(API_KEY_STORAGE, apiKey);
    } else {
      window.sessionStorage.removeItem(API_KEY_STORAGE);
    }
    return true;
  } catch {
    return false;
  }
}

function removeStoredApiKey(): void {
  removeLegacyApiKey();
  try {
    window.sessionStorage.removeItem(API_KEY_STORAGE);
  } catch {
    // The in-memory key is still cleared when browser storage is unavailable.
  }
}

function removeLegacyApiKey(): void {
  try {
    window.localStorage.removeItem(API_KEY_STORAGE);
  } catch {
    // Ignore unavailable persistent storage; it is never read for credentials.
  }
}

function supportsDownloadSse(value: unknown): boolean {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const capabilities = (value as Record<string, unknown>).capabilities;
  if (Array.isArray(capabilities)) {
    return capabilities.includes("downloads.sse");
  }
  if (typeof capabilities === "object" && capabilities !== null) {
    return (capabilities as Record<string, unknown>)["downloads.sse"] === true;
  }
  return false;
}

function delayWithAbort(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const done = () => {
      window.clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = window.setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

type TabStatus = "connected" | "disconnected" | "warning";

function TabButton(props: {
  tab: Tab;
  active: Tab | undefined;
  navigate: (tab: Tab) => void;
  icon: ComponentChildren;
  label: string;
  value?: string;
  state?: TabStatus;
}) {
  const statusId = props.value ? `nav-status-${props.tab}` : undefined;
  return (
    <a
      href={pathForRoute({ tab: props.tab })}
      class={`toolbar-item${props.active === props.tab ? " active" : ""}${props.state ? ` is-${props.state}` : ""}`}
      aria-label={props.label}
      aria-describedby={statusId}
      aria-current={props.active === props.tab ? "page" : undefined}
      onClick={(event) => {
        if (
          event.button === 0
          && !event.altKey
          && !event.ctrlKey
          && !event.metaKey
          && !event.shiftKey
        ) {
          event.preventDefault();
          props.navigate(props.tab);
        }
      }}
    >
      <span class="toolbar-icon" aria-hidden="true">{props.icon}</span>
      <span class="toolbar-copy">
        <span class="toolbar-label">{props.label}</span>
        {props.value && <strong id={statusId} title={props.value}>{props.value}</strong>}
      </span>
    </a>
  );
}
