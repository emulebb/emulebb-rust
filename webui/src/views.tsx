import type { ComponentChildren } from "preact";
import { useCallback, useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { ReportedNameTooltip, SearchObservations } from "./searchObservations";
import { SearchLocalLabels } from "./searchLocalEvidence";
import {
  searchDownloadKey, searchDownloadOutcomeLabels, type SearchDownloadOutcome
} from "./searchDownloads";
import { LibraryTags } from "./libraryTags";
import { clearEd2kHandoff, isEd2kFileLink, readEd2kHandoff } from "./ed2kHandoff";
import { PageVisible, useRefreshRead } from "./useRefreshRead";
import { DownloadNameEditor } from "./downloadNameEditor";
import { createDownloadWithChoice, OperationCancelledError } from "./downloadChoice";
import { type BrowseSelection, PEER_SELECTION_LIMIT, PeerDownloadFile, PeerDownloadQueue } from "./peerDownloads";
import { readCategoryPage } from "./categoryPages";
import { DiagnosticsStorage } from "./diagnosticsStorage";
import { pathForDownload, pathForRoute } from "./routes";
import {
  Ban,
  Clipboard,
  Disc3,
  Download,
  FileArchive,
  FileImage,
  FileText,
  Film,
  FolderPlus,
  Info,
  Link,
  Music2,
  Package,
  Pause,
  Play,
  Plug,
  RefreshCw,
  Save,
  Search,
  Server,
  Shield,
  Trash2,
  UserPlus
} from "lucide-preact";
import {
  Category,
  ClientBan,
  SettingsSnapshot,
  DownloadBatchItem,
  DownloadDetail,
  DownloadSummary,
  Stats,
  CursorPage,
  Friend,
  IpFilterStatus,
  KadNode,
  KadPublishCoverage,
  KadStatus,
  LogRecord,
  NatStatus,
  NetworkStatus,
  Page,
  PeerBrowsePage,
  PeerBrowseStart,
  RestClient,
  RuntimeDiagnostics,
  SearchItem,
  SearchResultMedia,
  SearchResult,
  SourceCounts,
  ServerItem,
  ServerStatus,
  LibraryScan,
  LibraryRoot,
  LibraryRootWatchState,
  SharedFileIgnores,
  Snapshot,
  Status,
  DownloadSource,
  DownloadDiscoverySource,
  DownloadConnectionRoute,
  Upload,
  VpnGuardStatus,
  CURSOR_EXPIRED,
  RestError,
  encodeSegment
} from "./api";
import { Action, CursorControls, DownloadDestination, EmptyRow, missingDestination, JsonPanel, Metric, PhoneRowActionButton, PhoneRowActions, phoneLayoutQuery, StatusPill, TableScroll, UpdateWarning } from "./components";
import {
  boolField,
  errorMessage,
  identityNameError,
  kadConnectionLabel,
  formatBytes,
  formatExactSearchBytes,
  formatDurationMs,
  formatKiBRate,
  formatPercent,
  formatProgress,
  formatRate,
  lifecycleLabel,
  numberField,
  parseNumber,
  stringField
} from "./format";

export type ActionNotice = { text: string; tone?: "success" | "info" | "warning" };
export type RunFunction = <T>(
  operation: () => Promise<T>,
  success: string | ((result: T) => ActionNotice),
  options?: { refresh?: boolean }
) => Promise<void>;

export { OperationCancelledError };

export type LinkAttempt = {
  controller: AbortController;
  position: number;
  total: number;
};

type LinkOutcome = {
  name: string;
  status: "Queued" | "Already present" | "Canceled" | "Failed" | "Not attempted" | "Saved" | "Check downloads";
  message?: string;
  review?: string;
};

/** Only confirmed per-link failures are independent. A lost reply, overloaded
 * listener or expired session stops this submission before the next write. */
async function submitLinks(
  { client, onLinkAttempt }: Pick<DownloadsViewProps, "client" | "onLinkAttempt">,
  links: string[], stopped: boolean, category: string, controller: AbortController,
) {
  const { signal } = controller;
  const rows: LinkOutcome[] = [];
  const retry: string[] = [];
  let stop = false;
  for (const link of links) {
    if (signal.aborted) throw new OperationCancelledError();
    const valid = isEd2kFileLink(link);
    const name = valid ? link.split("|", 3)[2].slice(0, 120) : "Invalid link";
    if (stop) {
      rows.push({ name, status: "Not attempted" });
    } else if (!valid) {
      rows.push({ name, status: "Failed", message: TRANSFER_ADD_LINK_TEXT_ERROR });
    } else {
      try {
        const reply = await createDownloadWithChoice(async (redownload) => {
          if (signal.aborted) throw new OperationCancelledError();
          const finish = onLinkAttempt?.({ controller, position: rows.length + 1, total: links.length });
          try {
            return await client.postWithStatus<DownloadSummary>("downloads", {
              source: { type: "ed2k-link", link }, intent: stopped ? "stopped" : "started", category: category || null, redownload,
            }, signal);
          } catch (caught) {
            if (signal.aborted) throw new OperationCancelledError();
            throw caught;
          } finally {
            finish?.();
          }
        });
        rows.push({ name, status: reply.status === 201 ? "Queued" : "Already present" });
        continue;
      } catch (caught) {
        if (signal.aborted) throw new OperationCancelledError();
        if (caught instanceof OperationCancelledError) {
          rows.push({ name, status: "Canceled" });
        } else {
          const message = errorMessage(caught).slice(0, 400);
          const rest = caught instanceof RestError ? caught : null;
          stop = !rest || ![400, 409, 413, 422].includes(rest.status);
          if (rest?.recovery === "committed") {
            rows.push({ name, status: "Saved", message });
            continue;
          }
          if (!rest || rest.recovery === "uncertain" || rest.status >= 500) {
            // Keep uncertain inputs available to copy, outside the resubmit list.
            rows.push({ name, status: "Check downloads", message, review: link });
            continue;
          }
          rows.push({ name, status: "Failed", message });
        }
      }
    }
    retry.push(link);
  }
  return { rows, retry };
}

export function Overview(props: {
  snapshot: Snapshot | null;
  stats: Partial<Stats>;
  transfers: DownloadSummary[] | null;
  snapshotStale?: boolean;
  previewFailed?: boolean;
  libraryScan: LibraryScan | null;
  kad: KadStatus;
}) {
  const server = props.snapshot?.status?.servers;
  const serverState = server?.connected ? "connected" : server?.connecting ? "connecting"
    : server?.connected === false ? "disconnected" : "unavailable";
  const kadState = kadConnectionLabel(props.kad);
  const resources = props.stats.downloadResources;
  const reload = props.libraryScan?.reloadProgress ?? props.snapshot?.status?.runtimeDiagnostics?.sharedDirectoryReloadProgress ?? {};
  const startupStages = startupStageRows(props.snapshot, reload, props.libraryScan?.hashingCount);
  return (
    <section class="view-grid">
      <Metric
        label="Download"
        value={props.stats.downloadSpeedKiBps == null ? "n/a" : formatKiBRate(props.stats.downloadSpeedKiBps)}
      />
      <Metric
        label={props.snapshotStale ? "Upload (30 s, stale)" : "Upload (last 30 s)"}
        value={props.stats.uploadSpeedKiBps == null ? "n/a" : formatKiBRate(props.stats.uploadSpeedKiBps)}
      />
      <Metric label="Downloads" value={props.snapshot?.downloads ? `${props.snapshot.downloads.unfinished} unfinished / ${props.snapshot.downloads.completed} completed` : "n/a"} />
      <Metric label="Download work" value={resources ? `${resources.active} active / ${resources.preparing} preparing / ${resources.waiting} waiting` : "n/a"} />
      <Metric label={props.snapshotStale ? "Uploads (stale)" : "Uploads"}
        value={`${props.stats.activeUploads ?? "unknown"} active / ${props.stats.waitingUploads ?? "unknown"} waiting`} />
      <Metric label="Shared" value={String(props.snapshot?.status?.runtimeDiagnostics?.sharedFileCount ?? "n/a")} />
      <Metric label="Kad" value={kadState} />

      {resources && <section class="panel card wide">
        <h2>Download resources</h2>
        <div class="kv">
          <span>Concurrency</span>
          <strong>{resources.concurrency.mode === "automatic" ? "Automatic" : `Configured limit ${resources.concurrency.configuredLimit}`}</strong>
          <span>Current target</span><strong>{resources.concurrency.target}</strong>
          <span>Active above target</span><strong>{resources.concurrency.burstActive}</strong>
          <span>Resident download cache</span>
          <strong>{formatBytes(resources.residentMemory.usedBytes)} / {formatBytes(resources.residentMemory.limitBytes)}</strong>
          <span>Soft cache target</span><strong>{formatBytes(resources.residentMemory.softTargetBytes)}</strong>
        </div>
        <p class="muted">Counts are live observations. Existing work drains when capacity falls. The cache budget is separate from total daemon memory.</p>
      </section>}

      <section class="panel card wide">
        <h2>Startup & Indexing</h2>
        <div class="stage-list">
          {startupStages.map((stage) => (
            <div class="stage-row" key={stage.label}>
              <span>{stage.label}</span>
              <StatusPill value={stage.status} />
              <strong>{stage.detail}</strong>
            </div>
          ))}
        </div>
        <p class="muted">eD2K servers do not acknowledge individual files. Kad shows publisher activity.
          Independent discovery and successful downloads require separate peer checks.</p>
        {reload.completedReadBytes != null && reload.plannedReadBytes != null && (
          <ProgressLine
            label="Hash reads"
            completed={reload.completedReadBytes}
            total={reload.plannedReadBytes}
            rate={reload.readRateBytesPerSec}
          />
        )}
      </section>

      <section class="panel card wide">
        <h2>Network</h2>
        <div class="kv">
          <span>Lifecycle</span>
          <strong>{lifecycleLabel(props.snapshot?.status?.lifecycle)}</strong>
          <span>Server</span>
          <strong>{serverState}</strong>
          <span>Kad UDP firewall</span>
          <strong>{props.kad.firewallState ?? "unknown"}</strong>
          <span>Shared bytes</span>
          <strong>n/a</strong>
        </div>
      </section>

      <section class="panel card wide">
        <h2>Recent Downloads</h2>
        {props.transfers ? <CompactTransferList transfers={props.transfers.slice(0, 8)} />
          : <p class="empty">{props.previewFailed ? "Unavailable" : "Loading..."}</p>}
      </section>
    </section>
  );
}

function startupStageRows(
  snapshot: Snapshot | null,
  reload: NonNullable<LibraryScan["reloadProgress"]>,
  hashingCount?: number
) {
  const status = snapshot?.status;
  const lifecycle = lifecycleLabel(status?.lifecycle);
  const activeHashes = reload.activeHashCount ?? hashingCount;
  const publisher = status?.runtimeDiagnostics?.ed2kPublish;
  const reported = stringField(publisher, "phase") || "unavailable";
  const offers = publisher?.publishedEntries;
  const noFiles = status?.runtimeDiagnostics?.sharedFileCount === 0;
  // The last publisher cycle can outlive its connection or shared catalog.
  const ed2kPhase = reported !== "published" ? reported
    : noFiles ? "no files" : status?.servers?.connected === false ? "waiting"
    : typeof offers === "number" && offers > 0 ? "offered" : "processed";
  const kadPhase = stringField(status?.runtimeDiagnostics?.kadPublish, "phase") || "unavailable";
  return [
    { label: "Core", status: lifecycle === "running" ? "complete" : lifecycle, detail: lifecycle },
    {
      label: "Shared scan",
      status: scanStateLabel(reload),
      detail: reload.scannedCount == null ? "n/a" : `${reload.scannedCount} scanned`
    },
    {
      label: "Hashing",
      status: activeHashes == null ? "unavailable" : activeHashes > 0 ? "active" : "idle",
      detail: reload.hashedCount == null || reload.plannedHashCount == null
        ? "n/a" : `${reload.hashedCount}/${reload.plannedHashCount} files`
    },
    { label: "eD2K publish", status: ed2kPhase, detail: ed2kPhase === "offered" ? `${offers} offered` : ed2kPhase },
    { label: "Kad publish", status: kadPhase, detail: kadPhase }
  ];
}

function ProgressLine(props: { label: string; completed?: number; total?: number; rate?: number }) {
  const percent = props.total ? Math.min(100, Math.max(0, ((props.completed ?? 0) / props.total) * 100)) : 0;
  return (
    <div class="progress-line">
      <div class="progress-head">
        <span>{props.label}</span>
        <strong>{formatPercent(props.completed, props.total)}</strong>
      </div>
      <div class="progress-track">
        <div class="progress-fill" style={{ width: `${percent}%` }} />
      </div>
      <div class="progress-foot">
        <span>{formatBytes(props.completed)} / {formatBytes(props.total)}</span>
        <span>{formatRate(props.rate)}</span>
      </div>
    </div>
  );
}

/** One independently paged evidence resource; refresh replaces its current page. */
export function PagedEvidence<T>(props: {
  path: string;
  label: string;
  client: RestClient;
  refreshGeneration: number;
  inline?: boolean;
  render: (items: T[]) => ComponentChildren;
  children?: ComponentChildren;
}) {
  const [open, setOpen] = useState(false);
  const [cursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<CursorPage<T> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const readEvidence = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    const query = new URLSearchParams({ limit: "100" });
    if (cursor) query.set("cursor", cursor);
    try {
      const value = await props.client.getPage<T>(`${props.path}?${query}`, signal);
      if (signal.aborted) return;
      setPage(value);
      setError("");
    } catch (caught) {
      if (!signal.aborted) setError(errorMessage(caught));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [props.client, props.path, cursor]);
  useRefreshRead(open || props.inline ? readEvidence : null, props.refreshGeneration);
  const change = (value: string | null) => { setPage(null); setError(""); setCursor(value); };
  const content = <div class="workflow-disclosure-content">
      {page ? props.render(page.data)
        : error ? <p role="alert">{error}</p> : <p role="status">Loading…</p>}
      {(cursor || page?.meta.nextCursor) &&
        <CursorControls cursor={cursor} nextCursor={page?.meta.nextCursor ?? null} loading={loading && !page} change={change} />}
      {props.children}
    </div>;
  if (props.inline) return <section class="download-evidence-section" aria-label={props.label}>
    <h3>{props.label}<UpdateWarning message={page ? error : ""} /></h3>
    {content}
  </section>;
  return <details class="workflow-disclosure" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>{props.label}<UpdateWarning message={page ? error : ""} /></summary>
    {content}
  </details>;
}

export type DownloadsViewProps = {
  categories: readonly string[];
  client: RestClient;
  run: RunFunction;
  refreshGeneration: number;
  downloadId?: string;
  onSelectDownload?: (id: string | null) => void;
  onDownloadRemoved?: (id: string) => void;
  onLinkAttempt?: (attempt: LinkAttempt) => () => void;
};

const downloadColumnLabels = {
  size: "Size",
  added: "Added",
  updated: "Updated",
  completed: "Completed",
  hash: "File hash",
} as const;

type DownloadColumn = keyof typeof downloadColumnLabels;
const downloadColumns = Object.keys(downloadColumnLabels) as DownloadColumn[];
const downloadColumnsKey = "emulebb.download.columns";

function readDownloadColumns(): DownloadColumn[] {
  try {
    const stored: unknown = JSON.parse(window.localStorage.getItem(downloadColumnsKey) ?? "null");
    if (Array.isArray(stored)) return downloadColumns.filter((column) => stored.includes(column));
  } catch {
    // Local storage is optional, including in private browser contexts.
  }
  return ["size"];
}

function transferDate(value: number | null): string {
  return value ? new Date(value * 1000).toLocaleString() : "—";
}

type DownloadPart = {
  index: number;
  start: number;
  end: number;
  sizeBytes: number;
  presentBytes: number;
  complete: boolean;
  corrupted: boolean;
};

type DownloadComment = {
  source: string;
  userName: string | null;
  fileName: string;
  comment: string;
  rating: number;
};

const downloadDiscoveryLabels: Record<DownloadDiscoverySource, string> = {
  serverTcp: "eD2K server TCP",
  serverUdp: "eD2K server UDP",
  kad: "Kad",
  sourceExchange: "Source exchange",
  searchResult: "Search result",
  fileLink: "eD2K link",
};

export function downloadDiscoveryLabel(source: DownloadSource): string {
  return source.discoverySource ? downloadDiscoveryLabels[source.discoverySource] : "Unknown";
}

const downloadConnectionLabels: Record<DownloadConnectionRoute, string> = {
  idle: "Idle",
  unknown: "Unknown",
  directTcp: "Direct TCP",
  serverCallback: "eD2K server callback",
  kadBuddyCallback: "Kad buddy callback",
  directUdpCallback: "Direct UDP callback",
};

export function downloadConnectionLabel(source: DownloadSource): string {
  return downloadConnectionLabels[source.connectionRoute];
}

/** Share download navigation, reads and mutations between the two layouts. */
export function useDownloads(props: DownloadsViewProps, options?: {
  initialView: string; onSelectionChange: () => void;
}) {
  const [view, setView] = useState(options?.initialView ?? "unfinished");
  const [selectedCategory, setCategory] = useState("");
  const [selectedCursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<CursorPage<DownloadSummary> | null>(null);
  const [loading, setLoading] = useState(false);
  const [listError, setListError] = useState("");
  const categoryRemoved = selectedCategory !== "" && !props.categories.includes(selectedCategory);
  const category = categoryRemoved ? "" : selectedCategory;
  const cursor = categoryRemoved ? null : selectedCursor;
  useLayoutEffect(() => {
    if (!categoryRemoved) return;
    setCategory("");
    setCursor(null);
    setPage(null);
    setListError("");
  }, [categoryRemoved]);
  const [handoff, setHandoff] = useState(() => readEd2kHandoff(window.location.hash));
  const [ed2kLinks, setEd2kLinks] = useState(handoff?.link ?? "");
  const [stoppedCreate, setStoppedCreate] = useState(false);
  const [linkCategory, setLinkCategory] = useState("");
  const linkCategoryMissing = missingDestination(props.categories, linkCategory);
  const [linkResults, setLinkResults] = useState<LinkOutcome[]>([]);
  const [submittingLinks, setSubmittingLinks] = useState(false);
  const linkController = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => linkController.current?.abort(), []);
  const [localSelectedId, setLocalSelectedId] = useState("");
  const selectedId = props.onSelectDownload ? props.downloadId ?? "" : localSelectedId;
  const [details, setDetails] = useState<DownloadDetail | null>(null);
  const [detailError, setDetailError] = useState("");
  const [nameRevision, setNameRevision] = useState(0);
  const selectDownload = (id: string) => {
    if (id !== selectedId) {
      if (props.onSelectDownload) props.onSelectDownload(id || null);
      else setLocalSelectedId(id);
    }
  };
  useLayoutEffect(() => {
    setDetails(null);
    setDetailError("");
    options?.onSelectionChange();
  }, [selectedId]);
  const linksError = transferLinksValidationError(ed2kLinks);
  const readDownloads = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    const query = new URLSearchParams({ view, limit: "100" });
    if (category) query.set("category", category);
    if (cursor) query.set("cursor", cursor);
    try {
      const value = await props.client.getPage<DownloadSummary>(`downloads?${query}`, signal);
      if (signal.aborted) return;
      setPage(value);
      setListError("");
    } catch (caught) {
      if (!signal.aborted) setListError(errorMessage(caught));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [props.client, view, category, cursor]);
  useRefreshRead(readDownloads, props.refreshGeneration);
  useEffect(() => {
    const receive = () => {
      const next = readEd2kHandoff(window.location.hash);
      setHandoff(next);
      if (next) {
        linkController.current?.abort();
        linkController.current = null;
        setSubmittingLinks(false);
        setLinkResults([]);
        setEd2kLinks(next.link);
      }
    };
    window.addEventListener("hashchange", receive);
    return () => window.removeEventListener("hashchange", receive);
  }, []);
  const consumeHandoff = () => { if (handoff) clearEd2kHandoff(); setHandoff(null); };
  const readDownloadDetails = useCallback(async (signal: AbortSignal) => {
    try {
      const value = await props.client.get<DownloadDetail>(`downloads/${selectedId}`, signal);
      if (signal.aborted) return;
      setDetails(value);
      setDetailError("");
    } catch (caught) {
      if (!signal.aborted) setDetailError(errorMessage(caught));
    }
  }, [props.client, selectedId]);
  useRefreshRead(selectedId ? readDownloadDetails : null, props.refreshGeneration + nameRevision);
  const changePage = (value: string | null) => {
    setPage(null);
    setListError("");
    setCursor(value);
    if (!props.onSelectDownload) selectDownload("");
  };
  const createDownloads = async () => {
    const links = transferLinksFromText(ed2kLinks);
    if (!links.length) throw new Error("At least one eD2K link is required");
    if (linksError) throw new Error(linksError);
    if (linkController.current || linkCategoryMissing) throw new OperationCancelledError();
    const controller = new AbortController();
    linkController.current = controller;
    setSubmittingLinks(true);
    setLinkResults([]);
    consumeHandoff();
    try {
      const { rows, retry } = await submitLinks(props, links, stoppedCreate, linkCategory, controller);
      if (controller.signal.aborted) throw new OperationCancelledError();
      setLinkResults(rows);
      setEd2kLinks(retry.join("\n"));
    } finally {
      if (!controller.signal.aborted) {
        linkController.current = null;
        setSubmittingLinks(false);
      }
    }
  };
  const remove = (job: DownloadSummary, deleteData: boolean) => {
    if (!window.confirm(deleteData
      ? `Delete "${job.name}" and its owned download data? This cannot be undone.`
      : `Remove "${job.name}" from the list? This keeps completed files and discards any partial download data.`)) return;
    void props.run(async () => {
      await props.client.controlDownloads("remove", [job.id], deleteData);
      if (props.onDownloadRemoved) props.onDownloadRemoved(job.id);
      else setLocalSelectedId((current) => current === job.id ? "" : current);
    }, "Download removed");
  };
  return {
    view, setView, category, setCategory, cursor, page, loading, listError,
    handoff, ed2kLinks, setEd2kLinks, stoppedCreate, setStoppedCreate, selectedId,
    details, detailError, selectDownload, linksError, submittingLinks, linkResults, consumeHandoff, changePage, createDownloads, remove,
    linkCategory, setLinkCategory, linkCategoryMissing,
    refreshName: () => setNameRevision((value) => value + 1)
  };
}

function verificationNotice([item]: DownloadBatchItem[]): ActionNotice {
  // Earlier daemons return the control status alone. A receipt cannot certify bytes.
  switch (item?.verification) {
    case "full":
      if (item.status === "accepted" && item.httpStatus === 200) return { text: "Verified the entire download." };
      break;
    case "partial": return { tone: "info", text: "Verified the previously completed parts. The download is incomplete." };
    case "partial-damaged": return { tone: "warning", text: "Some previously verified parts are damaged or missing." };
    case "damaged": return { tone: "warning", text: "Verification found damaged or missing data." };
    case "conflict": return { tone: "warning", text: "Verification found conflicting file hashes." };
    case "no-verified-parts": return { tone: "info", text: "Verification skipped. No verified parts are available yet." };
    case "no-storage": return { tone: "info", text: "Verification skipped. Download storage or size is unavailable." };
    case "already-running": return { tone: "info", text: "Verification is already running." };
    case "superseded": return { tone: "warning", text: "The download changed during verification. Check it again." };
  }
  return { tone: "info", text: "The daemon did not report what was verified." };
}

const downloadDetailSections = [
  ["info", "Info"], ["sources", "Sources"], ["parts", "Parts"], ["comments", "Comments"]
] as const;
type DownloadDetailSection = (typeof downloadDetailSections)[number][0];
export function DownloadsView(props: DownloadsViewProps) {
  const [browse, setBrowse] = useState<{ path: string; peer: string; request: number } | null>(null);
  const [columns, setColumns] = useState(readDownloadColumns);
  const [rowActions, setRowActions] = useState<{ id: string; trigger: HTMLButtonElement } | null>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const focusDetail = useRef(false);
  const [detailSelection, setDetailSelection] = useState<{ id: string; section: DownloadDetailSection }>();
  const [phoneLayout, setPhoneLayout] = useState(() => window.matchMedia?.(phoneLayoutQuery).matches ?? false);
  useEffect(() => {
    const query = window.matchMedia?.(phoneLayoutQuery);
    if (!query) return;
    const sync = () => setPhoneLayout(query.matches);
    query.addEventListener("change", sync);
    sync();
    return () => query.removeEventListener("change", sync);
  }, []);
  const {
    view, setView, category, setCategory, cursor, page, loading, listError,
    handoff, ed2kLinks, setEd2kLinks, stoppedCreate, setStoppedCreate, selectedId,
    details, detailError, selectDownload, linksError, submittingLinks, linkResults, consumeHandoff, changePage, createDownloads, remove,
    linkCategory, setLinkCategory, linkCategoryMissing, refreshName
  } = useDownloads(props, { initialView: "all", onSelectionChange: () => setBrowse(null) });
  const detailSection = detailSelection?.id === selectedId ? detailSelection.section : "info";
  const showsDetailSection = (section: DownloadDetailSection) => !phoneLayout || detailSection === section;
  const actionJob = page?.data.find((job) => job.id === rowActions?.id);
  const [linksOpen, setLinksOpen] = useState(Boolean(handoff));
  useEffect(() => setRowActions(null), [selectedId, cursor]);
  useLayoutEffect(() => {
    if (handoff) setLinksOpen(true);
  }, [handoff]);
  useLayoutEffect(() => {
    if (selectedId && focusDetail.current) {
      detailHeading.current?.focus();
      focusDetail.current = false;
    }
  }, [selectedId]);
  const openDetail = (id: string) => {
    if (selectedId === id) detailHeading.current?.focus();
    else {
      focusDetail.current = true;
      selectDownload(id);
    }
  };
  const controlJob = (action: "start" | "stop" | "verify", id: string) => {
    if (action === "verify") {
      void props.run(() => props.client.controlDownloads(action, [id]), verificationNotice);
      return;
    }
    void props.run(() => props.client.controlDownloads(action, [id]), action === "start" ? "Download started" : "Download stopped");
  };
  const changeColumn = (column: DownloadColumn, visible: boolean) => {
    const next = downloadColumns.filter((key) => key === column ? visible : columns.includes(key));
    setColumns(next);
    try {
      window.localStorage.setItem(downloadColumnsKey, JSON.stringify(next));
    } catch {
      // The column choice remains usable for the current view without storage.
    }
  };
  const columnValues: Record<DownloadColumn, (job: DownloadSummary) => ComponentChildren> = {
    size: (job) => job.sizeBytes === null ? "—" : formatBytes(job.sizeBytes),
    added: (job) => transferDate(job.createdAt),
    updated: (job) => transferDate(job.updatedAt),
    completed: (job) => transferDate(job.completedAt),
    hash: (job) => <code>{job.hash}</code>,
  };
  return <section class={selectedId ? "view-stack download-selected" : "view-stack"}>
    <section class="panel card download-list-panel">
      <div class="section-title"><div class="section-heading"><h2>Downloads</h2><UpdateWarning message={page ? listError : ""} /></div><div class="row-actions workflow-download-filters">
        <select class="form-select" aria-label="Download view" value={view} onInput={(event) => { setView(event.currentTarget.value); changePage(null); }}>
          <option value="all">All downloads</option><option value="unfinished">Unfinished</option><option value="completed">Completed</option>
        </select>
        <select class="form-select" aria-label="Download category" value={category} onInput={(event) => { setCategory(event.currentTarget.value); changePage(null); }}>
          <option value="">All categories</option>{props.categories.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
        <button class="btn" type="button" aria-expanded={linksOpen} aria-controls="download-link-form"
          onClick={() => setLinksOpen((open) => !open)}>Add eD2K links</button>
        <details class="download-column-picker">
          <summary class="btn">Columns</summary>
          <div class="download-column-options">
            {downloadColumns.map((column) => <label class="check" key={column}>
              <input class="form-check-input" type="checkbox" checked={columns.includes(column)}
                onChange={(event) => changeColumn(column, event.currentTarget.checked)} />
              {downloadColumnLabels[column]}
            </label>)}
          </div>
        </details>
      </div></div>
      {!page && listError && <div class="notice alert alert-danger" role="alert">{listError}</div>}
      <div id="download-link-form" class="workflow-add-links" hidden={!linksOpen}>
        {handoff && <p class={handoff.error ? "field-error" : "text-secondary"}>{handoff.error ?? "Review the linked file and press Add links to queue it."}</p>}
        <form class="form-row" onSubmit={(event) => { event.preventDefault(); void props.run(createDownloads, "Link results updated"); }}>
          <textarea class="form-control" aria-label="eD2K links" value={ed2kLinks} disabled={submittingLinks}
            placeholder="One eD2K link per line" aria-invalid={linksError ? "true" : "false"} onInput={(event) => setEd2kLinks(event.currentTarget.value)} />
          <DownloadDestination label="Link destination" categories={props.categories} value={linkCategory}
            onChange={setLinkCategory} disabled={submittingLinks} />
          <label class="check"><input class="form-check-input" type="checkbox" disabled={submittingLinks} checked={stoppedCreate} onInput={(event) => setStoppedCreate(event.currentTarget.checked)} />Stopped</label>
          <button class="btn" type="submit" disabled={submittingLinks || linkCategoryMissing || Boolean(linksError) || !ed2kLinks.trim()}><Download size={16} />Add links</button>
          {handoff && <button class="btn" type="button" onClick={() => { consumeHandoff(); setEd2kLinks(""); }}>Cancel links</button>}
        </form>
        {linksError && <p class="field-error">{linksError}</p>}
        {linkResults.length > 0 && <details class="subtle-row" open>
          <summary><span role="status">{linkResults.filter((row) => row.status === "Queued").length} of {linkResults.length} queued</span></summary>
          <ol aria-label="Link results">{linkResults.map((row, index) => <li key={index} style={{ overflowWrap: "anywhere" }}>
            {row.name} · <strong>{row.status}</strong>{row.message && <> · {row.message}</>}
            {row.review && <details><summary>Check before resubmitting</summary><code>{row.review}</code></details>}
          </li>)}</ol>
        </details>}
      </div>
      <TableScroll label="Downloads"><table class="table table-vcenter card-table workflow-table transfers-table" aria-label="Downloads"><thead><tr><th>Name</th><th>State</th><th>Progress</th><th>Speed</th><th title="Distinct sources observed with complete or partial copies">Seeds / Peers</th><th>Category</th>
        {columns.map((column) => <th key={column}>{downloadColumnLabels[column]}</th>)}<th class="download-table-actions">Actions</th></tr></thead><tbody>
        {(page?.data ?? []).map((job) => <tr key={job.id} class={selectedId === job.id ? "selected-row" : ""} onClick={(event) => {
          if (event.target instanceof Element && !event.target.closest("button, select, a, input, textarea")) selectDownload(job.id);
        }}>
          <td><div class="table-row-identity">{props.onSelectDownload ? <a href={pathForDownload(job.id)} class="download-name-button"
            aria-current={selectedId === job.id ? "page" : undefined} onClick={(event) => {
              if (event.button !== 0 || event.metaKey || event.altKey || event.ctrlKey || event.shiftKey) return;
              event.preventDefault();
              openDetail(job.id);
            }}><span>{job.name}</span></a> : <button type="button" class="download-name-button" aria-current={selectedId === job.id ? "true" : undefined}
            onClick={() => selectDownload(job.id)}><span>{job.name}</span></button>}
            <PhoneRowActionButton name={job.name} onOpen={(trigger) => setRowActions({ id: job.id, trigger })} />
          </div></td>
          <td><DownloadStateLabel download={job} /></td>
          <td>{job.progress === null ? <><span aria-hidden="true">—</span><span class="visually-hidden">Unknown progress</span></> : <div class="transfer-progress">
            <progress aria-label={`Progress for ${job.name}`} value={job.progress} max={1} />
            <span>{formatProgress(job)}</span>
          </div>}</td>
          <td class="transfer-speed">{formatRate(job.downloadRateBytesPerSecond)}</td>
          <td><SourceCountPair counts={job.observedSourceCounts} /></td>
          <td><select class="form-select" aria-label={`Category for ${job.name}`} value={job.category ?? ""} onInput={(event) => void props.run(() => props.client.patch(`downloads/${job.id}`, { category: event.currentTarget.value || null }), "Category updated")}>
            <option value="">Uncategorized</option>{props.categories.map((name) => <option key={name} value={name}>{name}</option>)}
          </select></td>
          {columns.map((column) => <td key={column}>{columnValues[column](job)}</td>)}
          <td class="download-table-actions"><div class="row-actions">
            <Action title="Start" icon={<Play size={15} />} disabled={job.state === "completed"} onClick={() => controlJob("start", job.id)} />
            <Action title="Stop" icon={<Ban size={15} />} disabled={job.state === "completed" || job.intent === "stopped"} onClick={() => controlJob("stop", job.id)} />
            <Action title="Verify" icon={<RefreshCw size={15} />} onClick={() => controlJob("verify", job.id)} />
            <Action title="Remove from list" description="Remove from list, keep completed files, and discard partial data"
              icon={<FileText size={15} />} onClick={() => remove(job, false)} />
            <Action title="Delete" icon={<Trash2 size={15} />} onClick={() => remove(job, true)} />
          </div></td>
        </tr>)}
        {page?.data.length === 0 && <EmptyRow colSpan={7 + columns.length} text="No downloads." />}
      </tbody></table></TableScroll>
      <div class="workflow-results-pagination" role="group" aria-label="Download pages">
        <CursorControls cursor={cursor} nextCursor={page?.meta.nextCursor ?? null} loading={loading && !page} change={changePage} />
      </div>
    </section>
    {actionJob && rowActions && !selectedId && <PhoneRowActions name={actionJob.name} trigger={rowActions.trigger} onDismiss={() => setRowActions(null)}>
      <button type="button" class="btn" onClick={() => { setRowActions(null); openDetail(actionJob.id); }}><Info size={16} />Download details</button>
      {actionJob.state !== "completed" && <button type="button" class="btn" onClick={() => {
        setRowActions(null);
        controlJob(actionJob.intent === "stopped" ? "start" : "stop", actionJob.id);
      }}>{actionJob.intent === "stopped" ? <><Play size={16} />Start download</> : <><Ban size={16} />Stop download</>}</button>}
      <button type="button" class="btn" onClick={() => { setRowActions(null); controlJob("verify", actionJob.id); }}><RefreshCw size={16} />Verify download</button>
      <div class="phone-row-actions-secondary">
        <button type="button" class="btn" onClick={() => { setRowActions(null); remove(actionJob, false); }}><FileText size={16} />Remove from list</button>
        <button type="button" class="btn" onClick={() => { setRowActions(null); remove(actionJob, true); }}><Trash2 size={16} />Delete</button>
      </div>
    </PhoneRowActions>}
    {selectedId && <section class="panel card download-detail-panel" key={selectedId}>
      <div class="section-title"><div class="section-heading"><h2 ref={detailHeading} tabIndex={-1}>Download details</h2>
        <UpdateWarning message={details ? detailError : ""} /></div>
        <span class="download-details-name">{details?.name ?? page?.data.find((job) => job.id === selectedId)?.name ?? selectedId}</span>
        {props.onSelectDownload && <button type="button" class="btn" onClick={() => selectDownload("")}>Back to downloads</button>}
      </div>
      {details?.id === selectedId && <DownloadNameEditor key={selectedId} job={details}
        client={props.client} run={props.run} reload={refreshName} />}
      {props.onSelectDownload && details && details.state !== "completed" &&
        <div class="download-detail-actions">
          {details.intent === "stopped" ? <button type="button" class="btn"
            onClick={() => void props.run(() => props.client.controlDownloads("start", [details.id]), "Download started")}>
            <Play size={16} />Start download
          </button> : <button type="button" class="btn"
            onClick={() => void props.run(() => props.client.controlDownloads("stop", [details.id]), "Download stopped")}>
            <Ban size={16} />Stop download
          </button>}
        </div>}
      {phoneLayout && <div class="download-detail-tabs" role="group" aria-label="Download detail sections">
        {downloadDetailSections.map(([section, label]) => <button type="button" key={section}
          class="btn" aria-pressed={detailSection === section}
          onClick={() => setDetailSelection({ id: selectedId, section })}>{label}</button>)}
      </div>}
      {showsDetailSection("info") && (details ? <dl class="workflow-facts">
        <div><dt>State</dt><dd><DownloadStateLabel download={details} /></dd></div>
        {details.state === "queued" && details.waitingDetail && <DownloadWaitFacts wait={details.waitingDetail} />}
        <div><dt>Progress</dt><dd>{phoneLayout && details.progress !== null &&
          <progress class="download-detail-progress" aria-label="Download progress" value={details.progress} max={1} />}
          {formatProgress(details)}</dd></div>
        <div><dt>Size</dt><dd>{details.sizeBytes === null ? "Unknown" : formatBytes(details.sizeBytes)}</dd></div>
        <div><dt>Category</dt><dd>{details.category ?? "Uncategorized"}</dd></div>
        {phoneLayout && <>
          <div><dt>Download speed</dt><dd>{formatRate(details.downloadRateBytesPerSecond)}</dd></div>
          <div><dt>Seeds / Peers</dt><dd><SourceCountPair counts={details.observedSourceCounts} /></dd></div>
          <div><dt>Added</dt><dd>{transferDate(details.createdAt)}</dd></div>
          <div><dt>Updated</dt><dd>{transferDate(details.updatedAt)}</dd></div>
          {details.completedAt !== null && <div><dt>Completed</dt><dd>{transferDate(details.completedAt)}</dd></div>}
          <div><dt>Payload</dt><dd>{details.payloadVerified ? "Verified" : "Not verified"}</dd></div>
          <div><dt>eD2K hash</dt><dd><code>{details.hash}</code></dd></div>
        </>}
        <div><dt>Delivery</dt><dd>{details.delivery.state === "delivered" ? "Delivered" : "Pending"}
          {details.delivery.displayPath && <span class="download-delivery-path">{details.delivery.displayPath}</span>}</dd></div>
        {details.deliveryRetry?.mode === "automatic" && <div><dt>Delivery retry</dt><dd>The daemon will retry automatically.</dd></div>}
        {details.deliveryRetry?.mode === "manual" && <div><dt>Delivery retry</dt><dd>
          Check the destination, then retry the verified file.{" "}
          <button class="btn" type="button" onClick={() => {
            const retry = details.deliveryRetry;
            if (retry?.mode === "manual") void props.run(
              () => props.client.retryDelivery(details.id, retry.generation), "Delivery request processed"
            );
          }}>Retry delivery</button>
        </dd></div>}
        {details.failure && <div><dt>Failure</dt><dd>{details.failure.message}</dd></div>}
      </dl> : detailError ? <div class="notice alert alert-danger" role="alert">{detailError}</div>
        : <p role="status">Loading download details…</p>)}
      <div class="workflow-sections">
        {showsDetailSection("sources") && <PagedEvidence<DownloadSource> path={`downloads/${selectedId}/sources`} label="Sources" inline={phoneLayout} client={props.client} refreshGeneration={props.refreshGeneration} render={(sources) => <TableScroll label="Download sources" pinFirstColumn><table class="table table-vcenter card-table"><thead><tr><th>Source</th><th>Discovered via</th><th>Connection route</th><th>State</th><th>Rate</th><th>Client software</th><th>Address</th><th>Client ID type</th><th>Reported names</th><th>Actions</th></tr></thead><tbody>
          {sources.map((source) => {
            const peer = source.id;
            const path = `downloads/${selectedId}/sources/${encodeSegment(peer)}/operations`;
            const reachableRememberedSource = source.downloadState === "remembered" && !source.lowId && Boolean(source.port);
            const canBrowse = !source.lowId && Boolean(peer && (source.viewSharedFiles || source.sharedFilesRequestPending || reachableRememberedSource));
            const browseTitle = !canBrowse ? "Shared-file browsing unavailable" : source.sharedFilesRequestPending ? "View browse progress" : "Browse shared files";
            const peerName = source.userName || source.address || peer;
            const browseSource = () => setBrowse((previous) => ({
              path: `${path}/browse`, peer: peerName, request: (previous?.request ?? 0) + 1,
            }));
            return <tr key={peer}>
            <td>{canBrowse ? <button type="button" class="table-item-link" title={browseTitle} onClick={browseSource}>{peerName}</button> : peerName}</td><td>{downloadDiscoveryLabel(source)}</td><td>{downloadConnectionLabel(source)}</td><td><StatusPill value={source.downloadState ?? "unknown"} /></td><td>{source.downloadRateBytesPerSecond == null ? "—" : formatRate(source.downloadRateBytesPerSecond)}</td>
            <td>{source.clientSoftware || "—"}</td>
            <td>{source.address ? (source.port ? peerAddress(source.address, source.port) : source.address) : "—"}</td>
            <td>{clientIdType(source.lowId)}</td>
            <td>{(source.reportedFileNames ?? []).map((name) => name.normalizedName).join(", ")}{source.reportedFileNamesHasMore ? " …" : ""}</td>
            <td><div class="row-actions"><Action title={browseTitle} icon={<Search size={15} />} disabled={!canBrowse} onClick={browseSource} />
              <Action title="Add friend" icon={<UserPlus size={15} />} disabled={!source.userHash} onClick={() => void props.run(() => props.client.post(`${path}/add-friend`), "Friend added")} />
              <Action title="Remove source" icon={<Trash2 size={15} />} onClick={() => void props.run(() => props.client.post(`${path}/remove`), "Source removed")} />
              <BanControls key={`${path}-${source.userHash}-${source.address}`} client={props.client} run={props.run} path={path}
                userHash={source.userHash} address={source.lowId ? undefined : source.address} /></div></td>
          </tr>; })}{sources.length === 0 && <EmptyRow colSpan={10} text="No sources for this download." />}
        </tbody></table></TableScroll>}>
          {browse && <SourceBrowsePanel key={`${browse.path}:${browse.request}`} path={browse.path} peer={browse.peer} client={props.client} close={() => setBrowse(null)} />}
        </PagedEvidence>}
        {showsDetailSection("parts") && <PagedEvidence<DownloadPart> path={`downloads/${selectedId}/parts`} label="Parts" inline={phoneLayout} client={props.client} refreshGeneration={props.refreshGeneration} render={(parts) => (
          <TableScroll label="Download parts"><table class="table table-vcenter card-table">
            <thead><tr><th>Part index</th><th>Start byte</th><th>End byte</th><th>Size</th><th>Present</th><th>State</th></tr></thead>
            <tbody>{parts.map((part) => <tr key={part.index}>
              <td>{part.index}</td><td>{part.start}</td><td>{part.end}</td><td>{formatBytes(part.sizeBytes)}</td>
              <td>{formatBytes(part.presentBytes)}</td><td>{part.corrupted ? "Corrupted" : part.complete ? "Complete" : "Incomplete"}</td>
            </tr>)}{parts.length === 0 && <EmptyRow colSpan={6} text="No parts for this download." />}</tbody>
          </table></TableScroll>
        )} />}
        {showsDetailSection("comments") && <PagedEvidence<DownloadComment> path={`downloads/${selectedId}/comments`} label="Comments" inline={phoneLayout} client={props.client} refreshGeneration={props.refreshGeneration} render={(comments) => (
          <TableScroll label="Download comments"><table class="table table-vcenter card-table">
            <thead><tr><th>User</th><th>Source</th><th>File name</th><th>Rating</th><th>Comment</th></tr></thead>
            <tbody>{comments.map((entry, index) => <tr key={index}>
              <td>{entry.userName || "—"}</td><td>{entry.source}</td><td>{entry.fileName}</td>
              <td>{Number.isInteger(entry.rating) && entry.rating >= 1 && entry.rating <= 5 ? `${entry.rating}/5` : "Unrated"}</td><td>{entry.comment}</td>
            </tr>)}{comments.length === 0 && <EmptyRow colSpan={5} text="No comments for this download." />}</tbody>
          </table></TableScroll>
        )} />}
        {showsDetailSection("info") && <details class="workflow-disclosure"><summary>Raw data</summary>
          <div class="workflow-disclosure-content">{details ? <JsonPanel value={details} /> : <p>Download data is unavailable.</p>}</div>
        </details>}
      </div>
    </section>}
  </section>;
}

const peerBrowsePageSize = 100;
const peerBrowseStatus: Record<PeerBrowsePage["status"], string> = {
  pending: "Waiting for shared files…",
  complete: "Browse complete",
  denied: "The peer denied the browse request.",
  timeout: "The peer did not finish the browse request in time.",
  disconnected: "The peer disconnected.",
  malformed: "The peer sent an invalid browse response.",
  limit: "The browse response reached the results limit.",
};

type SavedPeerPage = Pick<PeerBrowsePage, "total" | "offset" | "files"> & { savedAt: number };
type PeerBrowseListing = Omit<PeerBrowsePage, "browseId">;
type BrowsedFile = PeerBrowsePage["files"][number];

function PeerFileName({ file }: { file: BrowsedFile }) {
  const metadata = file.peerMetadata;
  const details = [
    metadata?.rating ? `Rated ${metadata.rating}/5` : "",
    mediaSummaryText(metadata),
  ].filter(Boolean).join(" · ");
  return <>
    <bdi>{file.displayName}</bdi>
    {details && <div class="text-secondary text-wrap text-break small">
      <strong>Reported by peer</strong> · <bdi>{details}</bdi>
    </div>}
  </>;
}

function SourceBrowsePanel(props: { path: string; peer: string; client: RestClient; close: () => void; snapshot?: string; canBrowse?: boolean }) {
  const [browseId, setBrowseId] = useState("");
  const [request, setRequest] = useState(props.snapshot ? 0 : 1);
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<PeerBrowseListing | null>(null);
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const filterHint = useId();
  const [filter, setFilter] = useState("");
  const [directory, setDirectory] = useState("");
  const [selection, setSelection] = useState<Map<string, BrowseSelection>>(new Map());
  const downloads = useContext(PeerDownloadQueue);
  const setBrowsing = downloads?.setBrowsing;
  useLayoutEffect(() => {
    setBrowsing?.(true);
    return () => setBrowsing?.(false);
  }, [setBrowsing]);
  const [destination, setDestination] = useState("");
  const categories = downloads?.categories ?? [];
  const destinationMissing = missingDestination(categories, destination);
  const [stopped, setStopped] = useState(false);
  const [review, setReview] = useState(false);
  const listing = useRef("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const switchListing = (nextRequest: number) => {
    setBrowseId("");
    setOffset(0);
    setSelection(new Map());
    listing.current = "";
    setReview(false);
    setRequest(nextRequest);
  };

  const beginRead = () => {
    setPage(null);
    setSavedAt(null);
    setError("");
    setLoading(true);
  };

  useLayoutEffect(() => {
    if (!request) return;
    let cancelled = false;
    beginRead();
    void props.client.post<PeerBrowseStart>(props.path).then((value) => {
      if (!cancelled) setBrowseId(value.browseId);
    }).catch((caught) => {
      if (!cancelled) {
        setError(errorMessage(caught));
        setLoading(false);
      }
    });
    return () => { cancelled = true; };
  }, [props.client, props.path, request]);

  const visible = useContext(PageVisible);
  useLayoutEffect(() => {
    if (!visible || (!browseId && (!props.snapshot || request))) return;
    // Invalidate the old rows before the new filter or page becomes actionable.
    // Only the explicit selection survives navigation within this listing.
    beginRead();
    const controller = new AbortController();
    const { signal } = controller;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const loadPage = async () => {
      try {
        const query = new URLSearchParams({ offset: String(offset), limit: String(peerBrowsePageSize) });
        if (filter) query.set("filter", filter);
        if (directory) query.set("directory", directory);
        let value: PeerBrowseListing;
        let identity: string;
        if (browseId) {
          const live = await props.client.get<PeerBrowsePage>(`${props.path}/${encodeSegment(browseId)}?${query}`, signal);
          if (signal.aborted) return;
          if (live.browseId !== browseId) {
            setSelection(new Map());
            throw new Error("The peer listing changed. Browse again.");
          }
          identity = JSON.stringify([props.path, "live", live.browseId]);
          value = live;
        } else {
          const saved = await props.client.get<SavedPeerPage>(`${props.snapshot}?${query}`, signal);
          if (signal.aborted) return;
          identity = JSON.stringify([props.snapshot, "saved", saved.savedAt]);
          setSavedAt(saved.savedAt);
          value = { ...saved, status: "complete" };
        }
        if (listing.current !== identity) setSelection(new Map());
        listing.current = identity;
        setPage(value);
        if (value.status === "pending") timer = setTimeout(() => void loadPage(), 1_000);
      } catch (caught) {
        if (!signal.aborted) {
          setPage(null);
          setError(errorMessage(caught));
        }
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    };
    void loadPage();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [visible, props.client, props.path, props.snapshot, request, browseId, offset, filter, directory]);

  const fileKey = (file: BrowseSelection) => `${file.fileHash.toLowerCase()}:${file.sizeBytes}`;
  const toggle = (file: BrowsedFile) => setSelection((current) => {
    const next = new Map(current);
    if (next.has(fileKey(file))) next.delete(fileKey(file));
    else if (next.size < PEER_SELECTION_LIMIT) next.set(fileKey(file), {
      fileHash: file.fileHash, displayName: file.displayName, sizeBytes: file.sizeBytes,
    });
    return next;
  });
  const queue = () => {
    if (destinationMissing || page?.status !== "complete") return;
    const source = savedAt === null ? { peer: props.peer, browseId } : { peer: props.peer, savedAt };
    if (downloads?.submit(source, { intent: stopped ? "stopped" : "started", category: destination }, [...selection.values()])) {
      setSelection(new Map());
    }
  };
  const full = selection.size >= PEER_SELECTION_LIMIT;
  const status = page ? peerBrowseStatus[page.status] : "Requesting shared files…";
  return <section class="panel card">
    <div class="section-title"><h2>Shared files from {props.peer}</h2>
      <div class="row-actions">
        {props.canBrowse !== false && <button type="button" class="btn" disabled={loading || page?.status === "pending"} onClick={() => switchListing(request + 1)}>Browse now</button>}
        <button type="button" class="btn" disabled={loading || offset === 0} onClick={() => setOffset(Math.max(0, offset - peerBrowsePageSize))}>Previous</button>
        <button type="button" class="btn" disabled={loading || !page || offset + page.files.length >= page.total} onClick={() => setOffset(offset + peerBrowsePageSize)}>Next</button>
        <button type="button" class="btn" onClick={props.close}>Close</button>
      </div>
    </div>
    {props.snapshot && request > 0 && <button type="button" class="btn" onClick={() => switchListing(0)}>View last saved list</button>}
    {savedAt !== null && <p>Saved {new Date(savedAt * 1000).toLocaleString()}</p>}
    <div class="form-row">
      <span id={filterHint} class="visually-hidden">Matches file names and folder names.</span>
      <input class="form-control" aria-label="Filter shared files" aria-describedby={filterHint}
        placeholder="Filter names and folders" maxLength={64} value={filter}
        onInput={(event) => {setOffset(0); setFilter(event.currentTarget.value);}} />
      <button type="button" class="btn" disabled={!directory} onClick={() => {setOffset(0); setDirectory("");}}>All folders</button>
      {directory && <span>{directory}</span>}
      <DownloadDestination label="Peer download destination" categories={categories} value={destination} onChange={setDestination} />
      <label class="check"><input class="form-check-input" type="checkbox" checked={stopped}
        onInput={event => setStopped(event.currentTarget.checked)} />Add stopped</label>
      <button type="button" class="btn" disabled={!downloads?.ready || destinationMissing || !selection.size || page?.status !== "complete"} onClick={queue}>
        Queue selected ({selection.size})
      </button>
      <button type="button" class="btn" disabled={!selection.size} onClick={() => setSelection(new Map())}>Clear selection</button>
    </div>
    <p class="text-secondary" role="status">
      {full ? `Selection limit reached (${PEER_SELECTION_LIMIT}). Deselect a file to add another.`
        : `Select up to ${PEER_SELECTION_LIMIT} files across pages of this list.`}
      {!downloads?.ready && " Review peer download results before starting another batch."}
    </p>
    {selection.size > 0 && <button type="button" class="btn" aria-expanded={review} onClick={() => setReview(!review)}>
      Review selected files
    </button>}
    {selection.size > 0 && review && <ol class="peer-download-files" aria-label="Selected peer files" tabIndex={0}>
        {[...selection.values()].map(file => <li key={fileKey(file)}><PeerDownloadFile file={file} /></li>)}
    </ol>}
    {error ? <div class="notice alert alert-danger" role="alert">{error}</div>
      : <p role="status">{status}{page && page.total > 0 ? ` · ${page.total} files` : ""}</p>}
    {page && <TableScroll label="Peer shared files" pinFirstColumn><table class="table table-vcenter card-table">
      <thead><tr><th>Select</th><th>Name</th><th>Directory</th><th>Size</th><th>File hash</th></tr></thead>
      <tbody>
        {page.files.map((file, index) => <tr key={`${page.offset + index}:${file.fileHash}`}>
          <td><label class="check peer-select"><input class="form-check-input" type="checkbox" aria-label={`Select ${file.displayName}`}
            disabled={page.status !== "complete" || (full && !selection.has(fileKey(file)))}
            checked={selection.has(fileKey(file))} onChange={() => toggle(file)} /></label></td>
          <td><PeerFileName file={file} /></td><td>{file.directory ? <button type="button" class="btn" onClick={() => {setOffset(0); setDirectory(file.directory ?? "");}}>{file.directory}</button> : "—"}</td><td>{formatBytes(file.sizeBytes)}</td><td>{file.fileHash}</td>
        </tr>)}
        {page.status === "complete" && page.files.length === 0 && <EmptyRow colSpan={5} text="No shared files." />}
      </tbody>
    </table></TableScroll>}
  </section>;
}

export type SearchViewProps = {
  searches: SearchItem[];
  selectedSearch: SearchItem | null;
  resultPage: CursorPage<SearchResult> | null;
  readError?: string;
  pendingDownloads: ReadonlyMap<string, symbol>;
  queueDownload: (
    key: string,
    create: (signal: AbortSignal) => Promise<SearchDownloadOutcome>
  ) => Promise<SearchDownloadOutcome | undefined>;
  resultCursor: string | null;
  sessionCursor: string | null;
  sessionNextCursor: string | null;
  selectSearchSessionsPage: (cursor: string | null) => void;
  selectedSearchId?: string;
  categories: readonly string[];
  client: RestClient;
  run: RunFunction;
  selectSearch: (searchId: string) => void;
  searchSort: string;
  searchOrder: string;
  selectSearchSort: (sort: string, order: string) => void;
  selectSearchPage: (cursor: string | null) => void;
  onSearchCreated: (search: SearchItem) => void;
  onSearchDeleted: (searchId: string) => void;
  onSearchesCleared: () => void;
};

export function queueSearchResult(
  props: Pick<SearchViewProps, "client" | "queueDownload" | "selectedSearchId" | "run">,
  result: SearchResult, category = "", paused = false
) {
  const searchId = props.selectedSearchId;
  if (!searchId) return;
  return props.run(
    () => requestSearchDownload(props, result, searchId, category, paused),
    "Download request accepted"
  );
}

async function requestSearchDownload(
  props: Pick<SearchViewProps, "client" | "queueDownload">,
  result: Pick<SearchResult, "id">, searchId: string, category: string, paused: boolean, offerRedownload = true
) {
  const outcome = await props.queueDownload(searchDownloadKey(searchId, result.id), async (signal) => {
    const path = `searches/${searchId}/results/${result.id}/download`;
    const create = (redownload: boolean) => props.client.postWithStatus<DownloadSummary>(path, {
      intent: paused ? "stopped" : "started", category: category || null, redownload
    }, signal);
    const reply = offerRedownload ? await createDownloadWithChoice(create) : await create(false);
    return reply.status === 201 ? "queued" : "existing";
  });
  if (!outcome) throw new OperationCancelledError();
  return outcome;
}

const SEARCH_BATCH_SELECTION_LIMIT = 200;
type SelectedSearchResult = Pick<SearchResult, "id" | "displayName">;
type SearchBatchOutcome = { id: string; name: string; status: string };

const searchTypeIcons = {
  audio: Music2, video: Film, image: FileImage, doc: FileText, arc: FileArchive,
  iso: Disc3, pro: Package, emulecollection: FolderPlus
};

function SearchType({ type }: { type?: string }) {
  const key = type?.toLowerCase();
  const Icon = (key && Object.hasOwn(searchTypeIcons, key) && searchTypeIcons[key as keyof typeof searchTypeIcons]) || FileText;
  return <span class="search-result-type"><Icon size={15} aria-hidden="true" />{type || "—"}</span>;
}

function incompleteServerResults(reason?: string | null) {
  return reason?.split("+").map(serverResultNotice).filter(Boolean).join(" ") || null;
}

function serverResultNotice(reason: string) {
  switch (reason) {
    case "server-timeout": return "The connected server did not answer the search.";
    case "server-continuation-timeout": return "Partial server results. The next page timed out.";
    case "server-page-limit": return "Partial server results. The server offered more than six pages.";
    case "global-udp-no-destinations": return "No other servers were eligible for the global search.";
    case "global-udp-dispatch-failed": return "The global search could not send any UDP requests.";
    case "global-udp-partial-dispatch": return "The global search could only send UDP requests to some eligible servers.";
    case "global-udp-receive-interrupted": return "The global search stopped receiving UDP replies early.";
    default: return null;
  }
}

function emptySearchResults(search: SearchItem | undefined | null, pageTotal?: number): string {
  if ((search?.resultCount ?? 0) > 0 || (pageTotal ?? 0) > 0) {
    return "This page is empty. The search has results on other pages or outside this view.";
  }
  const observed = search?.progress?.observedCandidates;
  const filtered = search?.progress?.locallyFilteredCandidates;
  if (observed === 0) return "The daemon has observed no candidate results so far.";
  if (observed != null && observed > 0 && filtered === observed) {
    return `Local filters excluded all ${observed.toLocaleString()} candidate observations. Try relaxing a filter.`;
  }
  return "No results.";
}

export function SearchView(props: SearchViewProps) {
  const [query, setQuery] = useState("");
  const [parentSearchId, setParentSearchId] = useState<string | null>(null);
  const [method, setMethod] = useState("automatic");
  const [fileType, setFileType] = useState("");
  const [extension, setExtension] = useState("");
  const [minSizeBytes, setMinSizeBytes] = useState("");
  const [maxSizeBytes, setMaxSizeBytes] = useState("");
  const [minAvailability, setMinAvailability] = useState("");
  const [minCompleteSources, setMinCompleteSources] = useState("");
  const [minBitrateKbps, setMinBitrateKbps] = useState("");
  const [minLengthSeconds, setMinLengthSeconds] = useState("");
  const [codec, setCodec] = useState("");
  const [title, setTitle] = useState("");
  const [album, setAlbum] = useState("");
  const [artist, setArtist] = useState("");
  const [category, setCategory] = useState("");
  const categoryRemoved = missingDestination(props.categories, category);
  const [paused, setPaused] = useState(false);
  const [observationSelection, setObservationSelection] = useState<{ session: string; claim: string } | null>(null);
  const queryInput = useRef<HTMLInputElement>(null);
  const [selection, setSelection] = useState<{ session: string; results: Map<string, SelectedSearchResult> } | null>(null);
  const [batchStatus, setBatchStatus] = useState<{ session: string; queued: number; rows: SearchBatchOutcome[] } | null>(null);
  const [batchRunning, setBatchRunning] = useState(false);
  const batchController = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => batchController.current?.abort(), [props.client]);
  const observationsPanel = useRef<HTMLDivElement>(null);
  const observationTrigger = useRef<HTMLButtonElement>(null);
  const activeObservation = observationSelection?.session === props.selectedSearchId ? observationSelection : null;
  useLayoutEffect(() => {
    if (!activeObservation) return;
    observationsPanel.current?.focus({ preventScroll: true });
    observationsPanel.current?.scrollIntoView?.({ block: "start" });
  }, [activeObservation]);

  const selectedSearch = props.selectedSearch?.id === props.selectedSearchId ? props.selectedSearch : null;
  const orderedSearches = props.searches;
  const selectedSummary = props.searches.find((search) => search.id === props.selectedSearchId);
  const displayedSearch = selectedSearch ?? selectedSummary;
  const results = props.resultPage?.data ?? [];
  const resultPending = (id: string) => props.pendingDownloads.has(searchDownloadKey(props.selectedSearchId ?? "", id));
  const selectedResults = new Map(selection?.session === props.selectedSearchId ? selection?.results : undefined);
  for (const id of selectedResults.keys()) {
    if (resultPending(id)) selectedResults.delete(id);
  }
  for (const result of results) {
    if (result.local.downloadId !== null) selectedResults.delete(result.id);
  }
  const eligibleResults = results.filter((result) => result.local.downloadId === null && !resultPending(result.id));
  const toggleBatchResult = (result: SearchResult) => {
    const session = props.selectedSearchId;
    if (!session) return;
    const next = new Map(selectedResults);
    if (next.has(result.id)) next.delete(result.id);
    else if (next.size < SEARCH_BATCH_SELECTION_LIMIT) {
      next.set(result.id, { id: result.id, displayName: result.displayName });
    }
    setSelection({ session, results: next });
  };
  const downloadBatch = async (batch: Iterable<SelectedSearchResult>) => {
    const searchId = props.selectedSearchId;
    if (!searchId || batchController.current || categoryRemoved) return;
    // Snapshot exact claim IDs and names before a refresh or sort changes the page.
    const requested = [...batch].slice(0, SEARCH_BATCH_SELECTION_LIMIT);
    const keepSelection = new Map<string, SelectedSearchResult>();
    const controller = new AbortController();
    batchController.current = controller;
    setBatchRunning(true);
    setBatchStatus(null);
    try {
      await props.run(async () => {
        let queued = 0;
        const rows: SearchBatchOutcome[] = [];
        for (const result of requested) {
          if (controller.signal.aborted) return;
          let status: string;
          try {
            const outcome = await requestSearchDownload(props, result, searchId, category, paused, false);
            if (outcome === "queued") queued++;
            status = searchDownloadOutcomeLabels[outcome];
          } catch (caught) {
            if (caught instanceof RestError && caught.code === "LOCAL_CONTENT_CHOICE_REQUIRED") status = "Already recorded locally";
            else if (caught instanceof RestError && caught.status === 404) status = "Result no longer available";
            else {
              status = errorMessage(caught);
              if (!(caught instanceof RestError && caught.code === "DOWNLOAD_CONFLICT")) {
                keepSelection.set(result.id, result);
              }
            }
          }
          rows.push({ id: result.id, name: result.displayName, status });
        }
        if (!controller.signal.aborted) {
          setBatchStatus({ session: searchId, queued, rows });
          setSelection((current) => current && current.session !== searchId ? current : { session: searchId, results: keepSelection });
        }
      }, "");
    } finally {
      batchController.current = null;
      setBatchRunning(false);
    }
  };
  const resultLoading = Boolean(props.selectedSearchId) && !props.resultPage && !props.readError;
  const searchQueryError = searchQueryValidationError(query);
  const searchSizeError = searchSizeValidationError(minSizeBytes, maxSizeBytes);
  const needsCompleteSources = Number(minCompleteSources) > 0;
  const completeSourcesError = method === "kad" && needsCompleteSources
    ? "Kad does not report complete sources. Clear the minimum or choose another search method."
    : null;
  const searchError = searchQueryError ?? searchSizeError ?? completeSourcesError;
  const displayedStatus = displayedSearch?.status ?? "unknown";
  const serverCoverage = displayedStatus === "completed"
    ? incompleteServerResults(displayedSearch?.statusReason)
    : null;
  const searchProgress = displayedSearch?.progress;
  const searchPhaseLabel = searchProgress?.phase
    ? searchProgress.phase.replace(/-/g, " ")
    : "—";
  const searchProgressLabel = searchProgress?.totalUnits != null
    ? `${searchProgress.completedUnits.toLocaleString()} / ${searchProgress.totalUnits.toLocaleString()} ${searchProgress.unit}`.trim()
    : displayedStatus === "running"
      ? "Active · dynamic scope"
      : displayedStatus === "queued"
        ? "Waiting"
        : "—";
  const resolvedMethodLabel = displayedSearch?.resolvedMethod
    ?? (displayedStatus === "queued" || displayedStatus === "running" ? "pending" : "none");
  const criteria = displayedSearch?.criteria;
  const criteriaRows = [
    criteria?.extension ? ["Extension", `.${criteria.extension.replace(/^\./, "")}`] : null,
    criteria?.minSizeBytes != null ? ["Minimum size", formatExactSearchBytes(criteria.minSizeBytes)] : null,
    criteria?.maxSizeBytes != null ? ["Maximum size", formatExactSearchBytes(criteria.maxSizeBytes)] : null,
    criteria?.minAvailability != null ? ["Minimum sources", String(criteria.minAvailability)] : null,
    criteria?.minCompleteSources != null ? ["Minimum complete", String(criteria.minCompleteSources)] : null,
    criteria?.minBitrateKbps != null ? ["Minimum bitrate", `${criteria.minBitrateKbps.toLocaleString()} kbps`] : null,
    criteria?.minLengthSeconds != null ? ["Minimum length", `${criteria.minLengthSeconds.toLocaleString()} s`] : null,
    criteria?.codec ? ["Codec", criteria.codec] : null,
    criteria?.title ? ["Title", criteria.title] : null,
    criteria?.album ? ["Album", criteria.album] : null,
    criteria?.artist ? ["Artist", criteria.artist] : null
  ].filter((row): row is string[] => row !== null);

  const startSearch = async () => {
    const normalizedQuery = normalizeSearchQuery(query);
    if (searchError) {
      throw new Error(searchError);
    }
    const next = await props.client.post<SearchItem>("searches", {
      query: normalizedQuery,
      ...(parentSearchId ? { parentSearchId } : {}),
      method,
      type: fileType,
      ...(extension.trim() ? { extension: extension.trim() } : {}),
      ...(minSizeBytes ? { minSizeBytes } : {}),
      ...(maxSizeBytes ? { maxSizeBytes } : {}),
      ...(minAvailability ? { minAvailability: Number(minAvailability) } : {}),
      ...(minCompleteSources ? { minCompleteSources: Number(minCompleteSources) } : {}),
      ...(minBitrateKbps ? { minBitrateKbps: Number(minBitrateKbps) } : {}),
      ...(minLengthSeconds ? { minLengthSeconds: Number(minLengthSeconds) } : {}),
      ...(codec.trim() ? { codec: codec.trim() } : {}),
      ...(title.trim() ? { title: title.trim() } : {}),
      ...(album.trim() ? { album: album.trim() } : {}),
      ...(artist.trim() ? { artist: artist.trim() } : {})
    });
    setParentSearchId(null);
    props.onSearchCreated(next);
  };

  const useSelectedCriteria = () => {
    if (!displayedSearch) return;
    const source = displayedSearch.criteria;
    queryInput.current?.focus();
    const numberText = (value: number | null | undefined) => value == null ? "" : String(value);
    setParentSearchId(displayedSearch.id);
    setQuery(displayedSearch.query ?? "");
    setMethod(displayedSearch.requestedMethod ?? "automatic");
    setFileType(displayedSearch.type ?? "");
    setExtension(source?.extension ?? "");
    setMinSizeBytes(source?.minSizeBytes ?? "");
    setMaxSizeBytes(source?.maxSizeBytes ?? "");
    setMinAvailability(numberText(source?.minAvailability));
    setMinCompleteSources(numberText(source?.minCompleteSources));
    setMinBitrateKbps(numberText(source?.minBitrateKbps));
    setMinLengthSeconds(numberText(source?.minLengthSeconds));
    setCodec(source?.codec ?? ""); setTitle(source?.title ?? "");
    setAlbum(source?.album ?? ""); setArtist(source?.artist ?? "");
  };

  const deleteSelectedSearch = async () => {
    const searchId = displayedSearch?.id;
    if (!searchId) {
      return;
    }
    await props.client.delete(`searches/${searchId}`);
    if (parentSearchId === searchId) setParentSearchId(null);
    props.onSearchDeleted(searchId);
  };

  const clearSearches = async () => {
    await props.client.delete("searches?confirm=true");
    setParentSearchId(null);
    props.onSearchesCleared();
  };

  return (
    <section class="panel card">
      <div class="section-title">
        <div class="section-heading"><h2>Search</h2><UpdateWarning message={props.resultPage ? props.readError : ""} /></div>
      </div>
      <form class="workflow-search-form" onSubmit={(event) => {
        event.preventDefault();
        if (!searchError) {
          void props.run(startSearch, "Search started", { refresh: false });
        }
      }}>
        <div class="form-row">
          <input ref={queryInput} class="form-control" aria-label="Search query" value={query} placeholder="Search query" aria-invalid={searchQueryError ? "true" : "false"} onInput={(event) => setQuery(event.currentTarget.value)} />
          <select class="form-select" aria-label="Search method" value={method} onInput={(event) => setMethod(event.currentTarget.value)}>
            <option value="automatic">Automatic</option>
            <option value="server">Server</option>
            <option value="global">Global</option>
            <option value="kad">Kad</option>
          </select>
          <select class="form-select" aria-label="File type" value={fileType} onInput={(event) => setFileType(event.currentTarget.value)}>
            <option value="">Any</option>
            <option value="audio">Audio</option>
            <option value="video">Video</option>
            <option value="image">Image</option>
            <option value="doc">Document</option>
            <option value="arc">Archive</option>
            <option value="iso">ISO</option>
            <option value="pro">Program</option>
            <option value="emulecollection">eMule collection</option>
          </select>
          <button class="btn" type="submit" disabled={!normalizeSearchQuery(query) || Boolean(searchError)}><Search size={16} />Start</button>
        </div>
        {parentSearchId && <div class="form-row"><span>New search linked to #{parentSearchId}</span>
          <button class="btn" type="button" onClick={() => setParentSearchId(null)}>Clear link</button></div>}
        {searchQueryError && <p class="field-error">{searchQueryError}</p>}
        {completeSourcesError && <div class="form-row">
          <span class="field-error" role="alert">{completeSourcesError}</span>
          <button type="button" class="btn" onClick={() => setMinCompleteSources("")}>Clear minimum</button>
        </div>}
        {method === "automatic" && needsCompleteSources &&
          <p>Automatic search will use eD2K servers for the minimum complete source count.</p>}
        <fieldset class="search-filters">
          <legend>Advanced search filters</legend>
          <div class="form-row">
            <input class="form-control" value={extension} maxlength={256} placeholder="Extension" onInput={(event) => setExtension(event.currentTarget.value)} />
            <input class="form-control" type="text" inputMode="numeric" value={minSizeBytes} placeholder="Minimum bytes" onInput={(event) => setMinSizeBytes(event.currentTarget.value)} />
            <input class="form-control" type="text" inputMode="numeric" value={maxSizeBytes} placeholder="Maximum bytes" onInput={(event) => setMaxSizeBytes(event.currentTarget.value)} />
            <input class="form-control" type="number" min="0" max="1000000" step="1" value={minAvailability} placeholder="Minimum sources" onInput={(event) => setMinAvailability(event.currentTarget.value)} />
            <input class="form-control" type="number" min="0" max="1000000" step="1" value={minCompleteSources} disabled={method === "kad"} placeholder="Minimum complete sources" onInput={(event) => setMinCompleteSources(event.currentTarget.value)} />
            <input class="form-control" type="number" min="0" max="4294967295" step="1" value={minBitrateKbps} placeholder="Minimum bitrate (kbps)" onInput={(event) => setMinBitrateKbps(event.currentTarget.value)} />
            <input class="form-control" type="number" min="0" max="4294967295" step="1" value={minLengthSeconds} placeholder="Minimum length (seconds)" onInput={(event) => setMinLengthSeconds(event.currentTarget.value)} />
            <input class="form-control" value={codec} maxlength={256} placeholder="Codec" onInput={(event) => setCodec(event.currentTarget.value)} />
            <input class="form-control" value={title} maxlength={256} placeholder="Title" onInput={(event) => setTitle(event.currentTarget.value)} />
            <input class="form-control" value={album} maxlength={256} placeholder="Album" onInput={(event) => setAlbum(event.currentTarget.value)} />
            <input class="form-control" value={artist} maxlength={256} placeholder="Artist" onInput={(event) => setArtist(event.currentTarget.value)} />
          </div>
          {searchSizeError && <p class="field-error">{searchSizeError}</p>}
        </fieldset>
      </form>
      {(orderedSearches.length > 0 || displayedSearch != null) && (
        <div class="form-row subtle-row search-session-row">
          <label for="search-session">Search session</label>
          <select
            id="search-session"
            class="form-select search-session-select"
            value={props.selectedSearchId ?? ""}
            onInput={(event) => props.selectSearch(event.currentTarget.value)}
          >
            {!props.selectedSearchId && <option value="" disabled>Select a search session</option>}
            {displayedSearch && !orderedSearches.some((search) => search.id === displayedSearch.id) &&
              <option value={displayedSearch.id}>#{displayedSearch.id} {displayedSearch.query} · {displayedStatus}</option>}
            {orderedSearches.map((search) => (
              <option key={search.id} value={search.id}>
                #{search.id} {search.query || "Untitled search"} · {search.status ?? "unknown"} · {search.resultCount} results
              </option>
            ))}
          </select>
          {displayedSearch && <StatusPill value={displayedStatus} />}
          {displayedSearch && ["queued", "running"].includes(displayedStatus) && (
            <button class="btn btn-outline-secondary" type="button"
              onClick={() => { void props.run(() => props.client.post(`searches/${displayedSearch.id}/stop`), "Search stopped"); }}>
              Stop search
            </button>
          )}
        </div>
      )}
      {serverCoverage && <p class="subtle-row" role="status">{serverCoverage}</p>}
      {(orderedSearches.length > 0 || displayedSearch != null || props.sessionCursor) && <div class="workflow-sections">
        <details class="workflow-disclosure">
          <summary>Session actions</summary>
          <div class="form-row workflow-disclosure-content">
            <button class="btn btn-outline-secondary" type="button" disabled={!displayedSearch} onClick={useSelectedCriteria}>
              Use criteria for new search
            </button>
            {displayedSearch?.parentSearchId && <button class="btn" type="button"
              onClick={() => props.selectSearch(displayedSearch.parentSearchId!)}>View parent #{displayedSearch.parentSearchId}</button>}
            <button
              class="btn btn-outline-secondary"
              type="button"
              disabled={!displayedSearch}
              onClick={() => {
                if (window.confirm("Delete this search session and its saved results?")) {
                  void props.run(deleteSelectedSearch, "Search session deleted", { refresh: false });
                }
              }}
            >
              <Trash2 size={15} />
              Delete session
            </button>
            <button
              class="btn btn-outline-danger"
              type="button"
              disabled={props.searches.length === 0 && !displayedSearch}
              onClick={() => {
                if (window.confirm("Clear every saved search session and result?")) {
                  void props.run(clearSearches, "Search sessions cleared", { refresh: false });
                }
              }}
            >
              <Trash2 size={15} />
              Clear sessions
            </button>
          </div>
          <div class="form-row workflow-disclosure-content" role="group" aria-label="Search session pages">
            <span>{props.searches.length} sessions on this page</span><CursorControls cursor={props.sessionCursor} nextCursor={props.sessionNextCursor}
              loading={false} change={props.selectSearchSessionsPage} />
          </div>
        </details>
        {displayedSearch && (
          <details class="workflow-disclosure"><summary>Session details</summary>
            <section class="search-session-inspector workflow-disclosure-content" aria-label="Search session details">
              <div class="kv search-session-kv">
                <span>Requested backend</span>
                <strong>{displayedSearch.requestedMethod ?? "unknown"}</strong>
                <span>Resolved backend</span>
                <strong>{resolvedMethodLabel}</strong>
                <span>File type</span>
                <strong>{displayedSearch.type || "any"}</strong>
                <span>Status reason</span>
                <strong>{displayedSearch.statusReason ?? "—"}</strong>
                <span>Search phase</span>
                <strong>{searchPhaseLabel}</strong>
                <span>Phase progress</span>
                <strong>{searchProgressLabel}</strong>
              </div>
              <div class="search-criteria" aria-label="Applied search criteria">
                <strong>Applied criteria</strong>
                {criteriaRows.length > 0 ? criteriaRows.map(([label, value]) => (
                  <span class="search-criterion" key={label}>{label}: {value}</span>
                )) : <span class="text-secondary">No additional filters</span>}
              </div>
            </section>
          </details>
        )}
      </div>}
      <div class="workflow-results-toolbar">
        <h3>Results</h3>
        <div class="form-row search-result-options" role="group" aria-label="Sort and download options">
          <label class="search-sort-label" for="search-result-sort">Sort results</label>
          <select
            id="search-result-sort"
            class="form-select"
            aria-label="Sort search results"
            value={`${props.searchSort}:${props.searchOrder}`}
            onInput={(event) => {
              const [sort, order] = event.currentTarget.value.split(":");
              props.selectSearchSort(sort, order);
            }}
          >
            <option value="sources:desc">Reported total sources, most first</option>
            <option value="completeSources:desc">Reported complete sources, most first</option>
            <option value="rating:desc">Rating, highest first</option>
            <option value="sizeBytes:desc">Size, largest first</option>
            <option value="sizeBytes:asc">Size, smallest first</option>
            <option value="displayName:asc">Name, A–Z</option>
            <option value="displayName:desc">Name, Z–A</option>
            <option value="fileType:asc">Type, A–Z</option>
            <option value="title:asc">Media title, A–Z</option>
            <option value="artist:asc">Artist, A–Z</option>
            <option value="album:asc">Album, A–Z</option>
            <option value="lengthSeconds:desc">Duration, longest first</option>
            <option value="bitrateKbps:desc">Bitrate, highest first</option>
            <option value="codec:asc">Codec, A–Z</option>
          </select>
          <DownloadDestination label="Download destination" categories={props.categories} value={category} onChange={setCategory} />
              <label class="check">
                <input class="form-check-input" type="checkbox" checked={paused} onInput={(event) => setPaused(event.currentTarget.checked)} />
                Queue paused
              </label>
          <button class="btn" type="button" disabled={categoryRemoved || batchRunning || !props.selectedSearchId || !(selectedResults.size || eligibleResults.length)}
            onClick={() => void downloadBatch(selectedResults.size ? selectedResults.values() : eligibleResults)}>
            <Download size={15} aria-hidden="true" />
            {selectedResults.size ? `Download selected (${selectedResults.size})` : "Download this page"}
          </button>
        </div>
      </div>
      {batchStatus?.session === props.selectedSearchId && batchStatus &&
        <details class="subtle-row">
          <summary><span role="status">{batchStatus.queued} of {batchStatus.rows.length} queued</span></summary>
          <ul>{batchStatus.rows.map((row) => <li key={row.id}>{row.name} · {row.status}</li>)}</ul>
        </details>}
      {!props.resultPage && props.readError && <div class="notice alert alert-danger" role="alert">{props.readError}</div>}
      <TableScroll label="Search results">
        <table class="table table-vcenter card-table workflow-table search-results-table" aria-label="Search results">
          <thead>
            <tr>
              <th scope="col"><span class="visually-hidden">Select for batch</span></th>
              <th>Name</th>
              <th>Size</th>
              <th title="Reported complete and partial source estimates from one search observation">Seeds / Peers</th>
              <th>Rating</th>
              <th>Type</th>
              <th>Details</th>
              <th>Hash</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {results.map((result) => {
              const mediaSummary = mediaSummaryText(result.media);
              const pending = resultPending(result.id);
              const active = result.local.downloadId !== null;
              return (
              <tr key={result.id}>
                <td><input class="form-check-input" type="checkbox"
                  aria-label={`Select ${result.displayName}`}
                  checked={selectedResults.has(result.id)}
                  disabled={batchRunning || !props.selectedSearchId || pending || active ||
                    (selectedResults.size === SEARCH_BATCH_SELECTION_LIMIT && !selectedResults.has(result.id))}
                  onChange={() => toggleBatchResult(result)} /></td>
                <td class="search-result-name-cell">
                  <ReportedNameTooltip client={props.client} session={props.selectedSearchId}
                    claim={result.id} name={result.displayName ?? result.hash} />
                  <SearchLocalLabels local={result.local} />
                  {result.nameWarning?.reason === "conflicting-titles" && (
                    <span class="search-result-media">
                      Check the name. {result.nameWarning.distinctTitles} conflicting titles were reported by{" "}
                      {result.nameWarning.reportingNetworks} networks for this file.{" "}
                      {result.nameWarning.truncated && `Sampled ${result.nameWarning.observationsReviewed} observations. `}
                      Review the reported names before downloading.
                    </span>
                  )}
                  {result.complete && <span class="search-result-complete">Complete file</span>}
                  {result.directory && <span class="search-result-directory">Folder: {result.directory}</span>}
                  {mediaSummary && <span class="search-result-media">{mediaSummary}</span>}
                  {result.aichHash && <span class="search-result-aich">AICH: {result.aichHash}</span>}
                </td>
                <td class="search-result-number" title={result.sizeBytes === null ? undefined : result.sizeBytes + " bytes"}>{result.sizeBytes === null ? "Unknown" : formatExactSearchBytes(result.sizeBytes)}</td>
                <td class="search-result-number">
                  <SourceCountPair counts={result.reportedSourceCounts} />
                </td>
                <td class="search-result-number">{result.rating === null ? "—" : `${result.rating}/5`}</td>
                <td><SearchType type={result.fileType} /></td>
                <td><button class="btn btn-icon btn-outline-secondary icon-button" type="button"
                  aria-label="Show result details" title="Show result details" aria-expanded={activeObservation?.claim === result.id}
                  aria-controls={activeObservation?.claim === result.id ? "search-observations-panel" : undefined}
                  onClick={(event) => {
                    if (!props.selectedSearchId) return;
                    observationTrigger.current = event.currentTarget;
                    setObservationSelection({ session: props.selectedSearchId, claim: result.id });
                  }}><Info size={15} aria-hidden="true" /></button></td>
                <td><code class="search-result-hash">{result.hash}</code></td>
                <td>
                  {!active && <button class="btn btn-icon btn-outline-secondary icon-button"
                    type="button"
                    title="Download this result"
                    aria-label={pending ? "Queuing…" : "Download"}
                    disabled={categoryRemoved || batchRunning || pending || !props.selectedSearchId}
                    onClick={() => void queueSearchResult(props, result, category, paused)}
                  >
                    <Download size={15} aria-hidden="true" />
                  </button>}
                </td>
              </tr>
              );
            })}
            {results.length === 0 && !props.readError && (
              <EmptyRow colSpan={9} text={resultLoading ? "Loading results…" : emptySearchResults(displayedSearch, props.resultPage?.meta.total)} />
            )}
          </tbody>
        </table>
      </TableScroll>
      {selectedSearch && (
        <div class="form-row subtle-row search-pagination" role="group" aria-label="Search result pages">
          <span>{results.length.toLocaleString()} results on this page · {(displayedSearch?.resultCount ?? 0).toLocaleString()} collected</span>
          <CursorControls cursor={props.resultCursor} nextCursor={props.resultPage?.meta.nextCursor ?? null}
            loading={resultLoading} change={props.selectSearchPage} />
        </div>
      )}
      {activeObservation && (
        <div id="search-observations-panel" class="workflow-observations" tabIndex={-1} ref={observationsPanel}>
          <SearchObservations key={`${activeObservation.session}:${activeObservation.claim}`}
            client={props.client} session={activeObservation.session} claim={activeObservation.claim}
            close={() => {
              setObservationSelection(null);
              const target = observationTrigger.current;
              (target?.isConnected ? target : queryInput.current)?.focus();
            }} />
        </div>
      )}
    </section>
  );
}

function mediaSummaryText(media?: Partial<SearchResultMedia>): string {
  if (!media) {
    return "";
  }
  const title = media.title?.trim();
  const artist = media.artist?.trim();
  const album = media.album?.trim();
  const codec = media.codec?.trim();
  const fields = [
    title ? `Title: ${title}` : "",
    artist ? `Artist: ${artist}` : "",
    album ? `Album: ${album}` : "",
    media.lengthSeconds && media.lengthSeconds > 0 ? formatMediaDuration(media.lengthSeconds) : "",
    media.bitrateKbps && media.bitrateKbps > 0 ? `${media.bitrateKbps.toLocaleString()} kbps` : "",
    codec ? `Codec: ${codec}` : ""
  ];
  return fields.filter(Boolean).join(" · ");
}


function formatMediaDuration(totalSeconds: number): string {
  const seconds = Math.max(0, Math.trunc(totalSeconds));
  const hours = Math.floor(seconds / 3_600);
  const minutes = Math.floor((seconds % 3_600) / 60);
  const remainder = seconds % 60;
  return hours > 0
    ? `${hours}:${String(minutes).padStart(2, "0")}:${String(remainder).padStart(2, "0")}`
    : `${minutes}:${String(remainder).padStart(2, "0")}`;
}

const ROOT_WATCH_LABEL: Record<LibraryRootWatchState, string> = {
  disabled: "Watch disabled",
  starting: "Starting watcher",
  watching: "Watching",
  degraded: "Watcher degraded",
  reconciling: "Recovering watcher",
};

export function SharingView(props: {
  onOpenRoot?: (id: string) => void;
  refreshGeneration: number;
  directories: LibraryScan | null;
  ignores: SharedFileIgnores | null;
  stats: Record<string, unknown>;
  sharedFileCount?: number;
  client: RestClient;
  run: RunFunction;
}) {
  const [path, setPath] = useState("");
  const [watchNewRoot, setWatchNewRoot] = useState(false);
  const [ignorePattern, setIgnorePattern] = useState("");
  const [rootCursor, setRootCursor] = useState<string | null>(null);
  const [rootPage, setRootPage] = useState<CursorPage<LibraryRoot> | null>(null);
  const [rootsLoading, setRootsLoading] = useState(false);
  const [rootsError, setRootsError] = useState("");
  const readRoots = useCallback(async (signal: AbortSignal) => {
    setRootsLoading(true);
    const query = new URLSearchParams({ limit: "100" });
    if (rootCursor) query.set("cursor", rootCursor);
    try {
      const page = await props.client.getPage<LibraryRoot>(`library/roots?${query}`, signal);
      if (signal.aborted) return;
      setRootPage(page);
      setRootsError("");
    } catch (caught) {
      if (!signal.aborted) setRootsError(errorMessage(caught));
    } finally {
      if (!signal.aborted) setRootsLoading(false);
    }
  }, [props.client, rootCursor]);
  useRefreshRead(readRoots, props.refreshGeneration);
  const roots = rootPage?.data ?? [];
  const customPatterns = props.ignores?.custom ?? [];
  const defaultIgnores = props.ignores?.defaults ?? [];
  const reload = props.directories?.reloadProgress ?? {};
  const pathError = sharedRootPathError(path);
  const sharedFileCount = props.sharedFileCount;

  const addRoot = async () => {
    if (!path.trim() || pathError) {
      return;
    }
    await props.client.post("library/roots", { path, watchEnabled: watchNewRoot });
    setPath("");
    setWatchNewRoot(false);
  };

  const removeRoot = (id: string) => props.client.delete(`library/roots/${id}`);

  const addIgnorePattern = async () => {
    const pattern = ignorePattern.trim();
    if (!pattern) {
      return;
    }
    await props.client.post("library/ignores", { pattern });
    setIgnorePattern("");
  };

  const removeIgnorePattern = (pattern: string) =>
    props.client.delete(`library/ignores?pattern=${encodeURIComponent(pattern)}`);

  return (
    <section class="view-grid">
      <Metric label="Roots on page" value={rootPage ? String(roots.length) : "n/a"} />
      <Metric label="Shared Files" value={String(sharedFileCount ?? "n/a")} />
      <Metric label="Shared Bytes" value="n/a" />
      <Metric label="Active Uploads" value={String(props.stats.activeUploads ?? "unknown")} />
      <Metric label="Waiting Uploads" value={String(props.stats.waitingUploads ?? "unknown")} />
      <Metric label="Hashing" value={String(props.directories?.hashingCount ?? reload.activeHashCount ?? "n/a")} />
      <Metric label="Reload" value={scanStateLabel(reload)} />
      <Metric label="Hashed" value={reload.hashedCount == null || reload.plannedHashCount == null
        ? "n/a" : `${reload.hashedCount}/${reload.plannedHashCount}`} />
      <Metric label="Read Rate" value={reload.readRateBytesPerSec == null ? "n/a" : formatRate(reload.readRateBytesPerSec)} />

      <section class="panel card wide sharing-panel">
        <div class="section-title">
          <h2>Shared Folders</h2>
          <div class="row-actions">
            <StatusPill value={props.directories ? sharingRunState(reload, props.directories.hashingCount ?? 0) : "unavailable"} />
            <button class="btn" type="button" onClick={() => void props.run(() => props.client.post("library/scan"), "Reload queued")}>
              <RefreshCw size={15} />
              Reload
            </button>
          </div>
        </div>
        <p class="hint">Incoming and category folders are shared automatically. Additional folder trees are recursive. Watching is optional and off by default; use Reload to scan on demand.</p>
        <form class="form-row" onSubmit={(event) => {
          event.preventDefault();
          if (!pathError) {
            void props.run(addRoot, "Folder added");
          }
        }}>
          <input class="form-control share-root-input" value={path} placeholder="Server folder path" aria-label="Server folder path" aria-invalid={pathError ? "true" : "false"} onInput={(event) => setPath(event.currentTarget.value)} />
          <label><input type="checkbox" checked={watchNewRoot} onChange={(event) => setWatchNewRoot(event.currentTarget.checked)} /> Watch for changes</label>
          <button class="btn" type="submit" disabled={!path.trim() || Boolean(pathError)}><FolderPlus size={16} />Add root</button>
        </form>
        {pathError && <p class="field-error">{pathError}</p>}
        <div class="section-title"><h3 class="panel-subhead">Configured Roots</h3>
          <CursorControls cursor={rootCursor} nextCursor={rootPage?.meta.nextCursor ?? null} loading={rootsLoading}
            change={(cursor) => { setRootsError(""); setRootPage(null); setRootCursor(cursor); }} />
        </div>
        {rootsError && <div class="notice alert alert-danger">
          {rootPage ? "Shared folders are stale." : "Shared folders unavailable."} {rootsError}
        </div>}
        <TableScroll label="Shared folders">
          <table class="table table-vcenter card-table root-table">
            <thead>
              <tr>
                <th class="root-path-column">Folder</th>
                <th class="root-mode-column">Mode</th>
                <th>Watch</th>
                <th class="root-status-column">Status</th>
                <th class="root-actions-column">Actions</th>
              </tr>
            </thead>
            <tbody>
              {roots.map((root) => (
                <tr key={root.id}>
                  <td class="path-cell" title={displayPath(root.path)}>{displayPath(root.path)}</td>
                  <td>{root.managed ? "Managed" : "Folder tree"}</td>
                  <td><input type="checkbox" checked={root.watchEnabled} aria-label={`Watch ${displayPath(root.path)}`}
                    onChange={(event) => {
                      const watchEnabled = event.currentTarget.checked;
                      void props.run(() => props.client.patch(`library/roots/${root.id}`, { watchEnabled }), "Watch policy updated");
                    }} /></td>
                  <td><StatusPill value={root.accessible === false || root.shareable === false ? "unavailable" : "available"} />
                    {root.watchEnabled && <div role="status">{ROOT_WATCH_LABEL[root.watchState]}</div>}
                    {root.scanRequired && <div><strong>Scan required</strong>
                      {root.watchState !== "reconciling" && <small> Use Reload to refresh library files.</small>}</div>}</td>
                  <td>
                    {!root.managed && <Action title="Remove" icon={<Trash2 size={15} />} onClick={() => {
                      if (window.confirm("Remove this shared folder tree?")) {
                        void props.run(() => removeRoot(root.id), "Folder removed");
                      }
                    }} />}
                    <div><a class="table-item-link" tabIndex={0} aria-label={`Files for ${displayPath(root.path)}`}
                      href={pathForRoute({ tab: "library", rootId: root.id })} onClick={(event) => {
                        if (!props.onOpenRoot || event.button !== 0 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                        event.preventDefault();
                        props.onOpenRoot(root.id);
                      }}>Files</a></div>
                  </td>
                </tr>
              ))}
              {rootPage && roots.length === 0 && <EmptyRow colSpan={5} text="No shared folders." />}
            </tbody>
          </table>
        </TableScroll>
      </section>

      <section class="panel card wide sharing-panel">
        <div class="section-title">
          <h2>Share Ignores</h2>
          <StatusPill value={props.ignores ? `${customPatterns.length} custom` : "unavailable"} />
        </div>
        <p class="hint">File name glob patterns apply across all shared trees. Matching files are removed from scans, live monitoring, and publication.</p>
        <form class="form-row" onSubmit={(event) => {
          event.preventDefault();
          if (ignorePattern.trim()) {
            void props.run(addIgnorePattern, "Ignore pattern added");
          }
        }}>
          <input class="form-control share-root-input" value={ignorePattern} placeholder="*.part or sample-*.bin" aria-label="File name ignore pattern" onInput={(event) => setIgnorePattern(event.currentTarget.value)} />
          <button class="btn" type="submit" disabled={!ignorePattern.trim()}><FolderPlus size={16} />Add pattern</button>
        </form>
        <h3 class="panel-subhead">Custom Patterns</h3>
        <TableScroll label="Default file ignores">
          <table class="table table-vcenter card-table root-table">
            <thead><tr><th>Pattern</th><th>Actions</th></tr></thead>
            <tbody>
              {customPatterns.map((item) => (
                <tr key={item.pattern}>
                  <td><code>{item.pattern}</code></td>
                  <td><Action title="Remove pattern" icon={<Trash2 size={15} />} onClick={() => void props.run(() => removeIgnorePattern(item.pattern), "Ignore pattern removed")} /></td>
                </tr>
              ))}
              {props.ignores && customPatterns.length === 0 && <EmptyRow colSpan={2} text="No custom ignore patterns." />}
            </tbody>
          </table>
        </TableScroll>
        <h3 class="panel-subhead">Default Rules</h3>
        <TableScroll label="Custom file ignores">
          <table class="table table-vcenter card-table root-table">
            <thead><tr><th>Pattern</th><th>Match</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>
              {defaultIgnores.map((rule) => (
                <tr key={rule.key}>
                  <td><code>{rule.pattern}</code></td>
                  <td>{rule.matchKind}</td>
                  <td><StatusPill value={rule.enabled ? "enabled" : "disabled"} /></td>
                  <td><button class="btn btn-sm" type="button" onClick={() => void props.run(() => props.client.patch(`library/ignores/defaults/${encodeURIComponent(rule.key)}`, { enabled: !rule.enabled }), rule.enabled ? "Default ignore disabled" : "Default ignore enabled")}>{rule.enabled ? "Disable" : "Enable"}</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      </section>

      <LibraryTags client={props.client} />

      {props.directories?.reloadProgress && <SharingProgress reload={props.directories.reloadProgress} />}
    </section>
  );
}

function SharingProgress({ reload }: { reload: NonNullable<LibraryScan["reloadProgress"]> }) {
  return (
    <>
      <section class="panel card wide progress-panel">
        <div class="section-title">
          <h2>Reload Progress</h2>
          <StatusPill value={scanStateLabel(reload)} />
        </div>
        <ProgressLine
          label="Total hashing reads"
          completed={reload.completedReadBytes}
          total={reload.plannedReadBytes}
          rate={reload.readRateBytesPerSec}
        />
        <div class="kv progress-kv">
          <span>Pending reload</span>
          <strong>{reload.pending ? "yes" : "no"}</strong>
          <span>Scanned</span>
          <strong>{reload.scannedCount ?? 0}</strong>
          <span>Planned</span>
          <strong>{reload.plannedHashCount ?? 0}</strong>
          <span>Active</span>
          <strong>{reload.activeHashCount ?? 0}</strong>
          <span>Recently hashed</span>
          <strong>{reload.hashedCount ?? 0}</strong>
          <span>Failed</span>
          <strong>{reload.failedHashCount ?? 0}</strong>
          <span>Reused</span>
          <strong>{reload.reusedCount ?? 0}</strong>
          <span>Changed</span>
          <strong>{reload.changedCount ?? 0}</strong>
          <span>New</span>
          <strong>{reload.newCount ?? 0}</strong>
          <span>Escaped paths</span>
          <strong>{reload.escapedDisplayPathCount ?? 0}</strong>
          <span>Skipped</span>
          <strong>{reload.skippedIntakeCount ?? 0}</strong>
          <span>Pruned</span>
          <strong>{reload.prunedCount ?? 0}</strong>
        </div>
      </section>

      <section class="panel card wide progress-panel">
        <h2>Hashing Now</h2>
        <ActiveHashList files={reload.active ?? []} />
      </section>

      <section class="panel card wide">
        <h2>Per Drive</h2>
        <DiskProgressTable disks={reload.disks ?? []} />
      </section>

      <section class="panel card wide">
        <h2>Recently Hashed</h2>
        <RecentHashTable files={reload.recent ?? []} />
      </section>

      <section class="panel card wide">
        <h2>Up Next</h2>
        <QueuedHashTable files={reload.upcoming ?? []} />
      </section>
    </>
  );
}

function scanStateLabel(reload: NonNullable<LibraryScan["reloadProgress"]>): string {
  const label = scanPhaseLabel(reload);
  if (label) return label;
  if (reload.pending && !reload.running) return "queued";
  if (reload.phase) return reload.phase;
  if (reload.running == null) return "unavailable";
  return reload.running ? "active" : "idle";
}

function scanPhaseLabel(reload: NonNullable<LibraryScan["reloadProgress"]>): string | undefined {
  if (reload.phase === "failed") {
    return "Scan failed";
  }
  if (reload.running && reload.phase === "rebuilding") {
    return "Rebuilding catalog";
  }
}

function sharingRunState(reload: NonNullable<LibraryScan["reloadProgress"]>, hashingCount: number): string {
  const label = scanPhaseLabel(reload);
  if (label) {
    return label;
  }
  if (reload.pending) {
    return "queued";
  }
  if (reload.running || hashingCount > 0) {
    return reload.phase ?? "hashing";
  }
  return "monitored";
}

function ActiveHashList(props: { files: NonNullable<LibraryScan["reloadProgress"]>["active"] }) {
  const files = props.files ?? [];
  if (files.length === 0) {
    return <p class="empty">No files are hashing right now.</p>;
  }
  return (
    <TableScroll label="Active hashing">
      <table class="table table-vcenter card-table">
        <thead><tr><th>File</th><th>Stage</th><th>Progress</th><th>Stage bytes</th><th>Size</th></tr></thead>
        <tbody>{files.map((file) => <tr key={file.id ?? file.path}>
          <td><strong>{file.name || displayPath(file.path) || "Unnamed file"}</strong>
            <div class="path-cell">{displayPath(file.path)}</div></td>
          <td><StatusPill value={file.stage ?? "hashing"} /></td>
          <td><ProgressLine label={`${file.reason ?? "hash"} on ${file.diskKey ?? "disk"}`}
            completed={file.readBytes} total={file.readBytesTotal} rate={file.readRateBytesPerSec} /></td>
          <td>{formatBytes(file.stageReadBytes)} / {formatBytes(file.stageTotalBytes)}</td>
          <td>{formatBytes(file.sizeBytes)}</td>
        </tr>)}</tbody>
      </table>
    </TableScroll>
  );
}

function DiskProgressTable(props: { disks: NonNullable<LibraryScan["reloadProgress"]>["disks"] }) {
  const disks = props.disks ?? [];
  return (
    <TableScroll label="Disk hashing progress">
      <table class="table table-vcenter card-table">
        <thead>
          <tr>
            <th>Drive</th>
            <th>Files</th>
            <th>Read</th>
            <th>Rate</th>
            <th>Current</th>
          </tr>
        </thead>
        <tbody>
          {disks.map((disk) => (
            <tr key={disk.diskKey ?? "disk"}>
              <td>{disk.diskKey ?? "unknown"}</td>
              <td>{disk.completedCount ?? 0}/{disk.plannedCount ?? 0} done, {disk.queuedCount ?? 0} queued</td>
              <td>{formatPercent(disk.completedReadBytes, disk.plannedReadBytes)}</td>
              <td>{formatRate(disk.readRateBytesPerSec)}</td>
              <td class="path-cell">{displayPath(disk.currentPath) || disk.currentName || ""}</td>
            </tr>
          ))}
          {disks.length === 0 && <EmptyRow colSpan={5} text="No drive hashing activity." />}
        </tbody>
      </table>
    </TableScroll>
  );
}

function RecentHashTable(props: { files: NonNullable<LibraryScan["reloadProgress"]>["recent"] }) {
  const files = props.files ?? [];
  return (
    <TableScroll label="Recently hashed files">
      <table class="table table-vcenter card-table">
        <thead>
          <tr>
            <th>File</th>
            <th>Result</th>
            <th>Read</th>
            <th>Rate</th>
            <th>Time</th>
          </tr>
        </thead>
        <tbody>
          {files.map((file) => (
            <tr key={file.id ?? file.path}>
              <td class="path-cell">{displayPath(file.path) || file.name}</td>
              <td><StatusPill value={file.result ?? "unknown"} /></td>
              <td>{formatBytes(file.readBytes)} / {formatBytes(file.readBytesTotal)}</td>
              <td>{formatRate(file.averageReadRateBytesPerSec)}</td>
              <td>{formatDurationMs(file.durationMs)}</td>
            </tr>
          ))}
          {files.length === 0 && <EmptyRow colSpan={5} text="No recently hashed files." />}
        </tbody>
      </table>
    </TableScroll>
  );
}

function QueuedHashTable(props: { files: NonNullable<LibraryScan["reloadProgress"]>["upcoming"] }) {
  const files = props.files ?? [];
  return (
    <TableScroll label="Queued hashing work">
      <table class="table table-vcenter card-table">
        <thead>
          <tr>
            <th>Order</th>
            <th>File</th>
            <th>Size</th>
            <th>Drive</th>
            <th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {files.map((file) => (
            <tr key={file.id ?? file.path}>
              <td>{(file.order ?? 0) + 1}</td>
              <td class="path-cell">{displayPath(file.path) || file.name}</td>
              <td>{formatBytes(file.sizeBytes)}</td>
              <td>{file.diskKey ?? ""}</td>
              <td>{file.reason ?? ""}</td>
            </tr>
          ))}
          {files.length === 0 && <EmptyRow colSpan={5} text="No queued hashing work." />}
        </tbody>
      </table>
    </TableScroll>
  );
}

type BanProps = { client: RestClient; run: RunFunction };

type BanTarget = BanProps & {
  path: string;
  userHash?: string | null;
  address?: string;
};

function BanControls(props: BanTarget) {
  const [open, setOpen] = useState(false);
  // The two marker bytes alone are not a usable eD2K identity.
  const raw = props.userHash ?? "";
  const userHash = /^[0-9a-f]{32}$/i.test(raw)
    && /[^0]/.test(raw.slice(0, 10) + raw.slice(12, 28) + raw.slice(30)) ? raw : undefined;
  const address = props.address && props.address !== "0.0.0.0" && !props.address.includes(":")
    ? props.address : undefined;
  return <>
    <button type="button" class="btn btn-icon btn-outline-secondary icon-button"
      aria-haspopup="dialog" aria-label="Manage bans" title="Manage bans"
      disabled={!userHash && !address} onClick={() => setOpen(true)}>
      <Ban size={15} aria-hidden="true" />
    </button>
    {open && <BanDialog {...props} userHash={userHash} address={address} dismiss={() => setOpen(false)} />}
  </>;
}

function BanDialog(props: BanTarget & { dismiss: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  const apply = (scope: ClientBan["scope"], ban: boolean) => {
    const label = scope === "peer" ? "Peer" : "IPv4";
    props.dismiss();
    void props.run(
      () => props.client.post(`${props.path}/${ban ? "ban" : "unban"}`, { scope }),
      `${label} ban ${ban ? "applied" : "removed"}`
    );
  };
  return <dialog ref={ref} class="ban-dialog" aria-label="Manage bans" onClose={props.dismiss}>
    <h3>Manage bans</h3>
    <p>Bans last four hours. Removing one leaves any other ban in effect.</p>
    <section>
      <h4>Peer identity</h4>
      <code>{props.userHash ?? "No usable identity"}</code>
      <div class="row-actions">
        <button type="button" class="btn btn-danger" disabled={!props.userHash} onClick={() => apply("peer", true)}>Ban peer</button>
        <button type="button" class="btn" disabled={!props.userHash} onClick={() => apply("peer", false)}>Unban peer</button>
      </div>
    </section>
    <section>
      <h4>IPv4 address</h4>
      <code>{props.address ?? "No direct address"}</code>
      {props.address && <p>Affects every peer on this address.</p>}
      <div class="row-actions">
        <button type="button" class="btn btn-danger" disabled={!props.address} onClick={() => apply("ipv4", true)}>Ban IPv4</button>
        <button type="button" class="btn" disabled={!props.address} onClick={() => apply("ipv4", false)}>Unban IPv4</button>
      </div>
    </section>
    <button type="button" class="btn" onClick={props.dismiss}>Close</button>
  </dialog>;
}

const banOrigin = {
  automatic: "Automatic", upload: "Upload", uploadQueue: "Upload queue", downloadSource: "Download source"
} satisfies Record<ClientBan["origin"], string>;

function ClientBans(props: BanProps & { refreshGeneration: number }) {
  const revoke = (entry: ClientBan) => {
    const label = entry.scope === "peer" ? "peer" : "IPv4";
    if (window.confirm(`Revoke the ${label} ban for ${entry.target}? Other bans stay in effect.`)) {
      void props.run(() => props.client.post(`bans/${encodeSegment(entry.id)}/operations/revoke`), "Ban revoked");
    }
  };
  return <PagedEvidence<ClientBan> path="bans" label="Active bans" client={props.client}
    refreshGeneration={props.refreshGeneration} render={(entries) =>
      <TableScroll label="Active bans">
        <table class="table table-vcenter card-table" aria-label="Active bans">
          <thead><tr><th>Scope</th><th>Target</th><th>Origin</th><th>Time left</th><th>Actions</th></tr></thead>
          <tbody>
            {entries.map((entry) => <tr key={entry.id}>
              <td>{entry.scope === "peer" ? "Peer" : "IPv4"}</td>
              <td><code>{entry.target}</code></td>
              <td>{banOrigin[entry.origin]}</td>
              <td>{formatDurationMs(entry.expiresInSeconds * 1000)}</td>
              <td><button type="button" class="btn btn-sm" onClick={() => revoke(entry)}>
                <Shield size={15} aria-hidden="true" />Revoke
              </button></td>
            </tr>)}
            {!entries.length && <EmptyRow colSpan={5} text="No active bans on this page." />}
          </tbody>
        </table>
      </TableScroll>} />;
}

type UploadLane = "active" | "queue";

type UploadRow = {
  key: string;
  lane: UploadLane;
  item: Upload;
};

function useUploadPage(client: RestClient, refreshGeneration: number, resource: "uploads" | "upload-queue", countTotal = true) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<CursorPage<Upload> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const change = (value: string | null) => {
    setPage(null);
    setError("");
    setCursor(value);
  };
  const read = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    const query = new URLSearchParams({ limit: "100" });
    if (countTotal) query.set("countTotal", "true");
    if (cursor) query.set("cursor", cursor);
    try {
      const result = await client.getPage<Upload>(`${resource}?${query}`, signal);
      if (!signal.aborted) {
        setPage(result);
        setError("");
      }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof RestError && error.code === CURSOR_EXPIRED && cursor) {
        change(null);
      } else {
        setError(errorMessage(error));
      }
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [client, countTotal, cursor, resource]);
  useRefreshRead(read, refreshGeneration);
  return { cursor, page, loading, error, change };
}

export function UploadsView(props: { refreshGeneration: number; client: RestClient; run: RunFunction }) {
  const active = useUploadPage(props.client, props.refreshGeneration, "uploads");
  const queue = useUploadPage(props.client, props.refreshGeneration, "upload-queue");
  const uploads = active.page?.data ?? [];
  const uploadQueue = queue.page?.data ?? [];
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState("rank");
  const [selectedKey, setSelectedKey] = useState("");
  const rows = useMemo(
    () => [
      ...uploads.map((item) => ({ key: uploadRowKey("active", item), lane: "active" as const, item })),
      ...uploadQueue.map((item) => ({ key: uploadRowKey("queue", item), lane: "queue" as const, item }))
    ],
    [uploadQueue, uploads]
  );
  const visibleRows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const filtered = needle
      ? rows.filter((row) => uploadSearchText(row).includes(needle))
      : rows;
    return [...filtered].sort((left, right) => compareUploadRows(left, right, sort));
  }, [filter, rows, sort]);
  const activeRows = visibleRows.filter((row) => row.lane === "active");
  const queueRows = visibleRows.filter((row) => row.lane === "queue");
  const selected = visibleRows.find((row) => row.key === selectedKey) ?? visibleRows[0];
  // WHY: a missing lane makes combined counts incomplete, even if the other page is empty.
  const complete = active.page !== null && queue.page !== null;
  const metric = (value: number | string | undefined, error: string) =>
    value == null ? "unknown" : error ? `${value} (stale)` : String(value);
  const pageMetric = (value: number | string) => metric(complete ? value : undefined, active.error || queue.error);
  const lowIdCount = rows.filter((row) => row.item.lowId).length;
  const friendSlotCount = rows.filter((row) => row.item.friendSlot).length;
  const topFile = topRequestedFile(rows);

  return (
    <section class="view-stack">
      <section class="view-grid">
        <Metric label="Active Slots" value={metric(active.page?.meta.total, active.error)} />
        <Metric label="Waiting" value={metric(queue.page?.meta.total, queue.error)} />
        <Metric label="Friend Slots (page)" value={pageMetric(friendSlotCount)} />
        <Metric label="LowID Peers (page)" value={pageMetric(lowIdCount)} />
        <Metric label="Top File (page)" value={pageMetric(topFile.name)} />
        <Metric label="Top Requests (page)" value={pageMetric(topFile.count)} />
      </section>
      <section class="panel card">
        <div class="section-title">
          <h2>Upload Queue Inspector</h2>
          {complete && <span>{pageMetric(`${visibleRows.length} clients`)}</span>}
        </div>
        <div class="form-row">
          <input class="form-control" value={filter} placeholder="Filter visible clients, files, hashes, software or state" onInput={(event) => setFilter(event.currentTarget.value)} />
          <select class="form-select" value={sort} onInput={(event) => setSort(event.currentTarget.value)}>
            <option value="rank">Rank</option>
            <option value="rate">Speed</option>
            <option value="uploaded">Uploaded</option>
            <option value="wait">Wait</option>
            <option value="file">File</option>
          </select>
        </div>
        <ClientBans {...props} />
      </section>
      <UploadTable state={active} rows={activeRows} basePath="uploads" client={props.client} run={props.run}
        selectedKey={selected?.key ?? ""} onSelect={setSelectedKey} />
      <UploadTable state={queue} rows={queueRows} basePath="upload-queue" client={props.client} run={props.run}
        selectedKey={selected?.key ?? ""} onSelect={setSelectedKey} />
      {selected
        ? <UploadPeerInspector key={selected.key} row={selected} client={props.client} refreshGeneration={props.refreshGeneration} />
        : <section class="panel card"><p class="empty">No upload peer selected.</p></section>}
    </section>
  );
}

function UploadTable(props: {
  state: ReturnType<typeof useUploadPage>;
  rows: UploadRow[];
  basePath: "uploads" | "upload-queue";
  client: RestClient;
  run: RunFunction;
  selectedKey: string;
  onSelect: (key: string) => void;
}) {
  const { page, cursor, loading, error, change } = props.state;
  const active = props.basePath === "uploads";
  const title = active ? "Active Uploads" : "Upload Queue";
  const failure = active
    ? (page ? "Active uploads are stale." : "Active uploads unavailable.")
    : (page ? "Upload queue is stale." : "Upload queue unavailable.");
  return <>
    <section class="panel card">
      <div class="section-title">
        <h2>{title}</h2>
        {page && <span>{props.rows.length} clients</span>}
      </div>
      {error && <p class="notice alert alert-danger" role="status">{failure} {error}</p>}
      <TableScroll label={title} pinFirstColumn>
        <table class="table table-vcenter card-table" aria-label={title}>
          <thead>
            <tr>
              <th>Client</th>
              <th>State</th>
              <th>Rank</th>
              <th>File</th>
              <th>Parts</th>
              <th>Speed</th>
              <th>Uploaded</th>
              <th>Wait</th>
              <th>Client software</th>
              <th>Client ID type</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {props.rows.map((row) => {
              const upload = row.item;
              const clientId = upload.id ?? "";
              const encoded = encodeSegment(clientId);
              return (
                <tr key={row.key} class={props.selectedKey === row.key ? "selected-row" : ""} onClick={() => props.onSelect(row.key)}>
                  <td>
                    <button type="button" class="table-item-link" onClick={() => props.onSelect(row.key)}>
                      {uploadEndpoint(upload)}
                    </button>
                  </td>
                  <td><StatusPill value={uploadState(upload)} /></td>
                  <td>{upload.queueRank ?? ""}</td>
                  <td>{upload.requestedFileName ?? ""}</td>
                  <td>{uploadParts(upload)}</td>
                  <td class="transfer-speed">{formatRate(upload.uploadRateBytesPerSec)}</td>
                  <td>{formatBytes(upload.sessionUploadedBytes)}</td>
                  <td>{formatDurationMs(upload.waitTimeSeconds * 1000)}</td>
                  <td>{upload.clientSoftware || "—"}</td>
                  <td>{clientIdType(upload.lowId)}</td>
                  <td>
                    <div class="row-actions">
                      <Action title="Release slot" icon={<Play size={15} />} onClick={() => void props.run(() => props.client.post(`${props.basePath}/${encoded}/operations/release-slot`), "Upload slot released")} />
                      <Action title="Add friend" icon={<UserPlus size={15} />} onClick={() => void props.run(() => props.client.post(`${props.basePath}/${encoded}/operations/add-friend`), "Friend added")} />
                      <Action title="Remove friend" icon={<Trash2 size={15} />} onClick={() => void props.run(() => props.client.post(`${props.basePath}/${encoded}/operations/remove-friend`), "Friend removed")} />
                      <BanControls key={`${encoded}-${upload.userHash}-${upload.address}`} client={props.client} run={props.run}
                        path={`${props.basePath}/${encoded}/operations`} userHash={upload.userHash} address={upload.address} />
                      <Action title="Remove" icon={<Trash2 size={15} />} onClick={() => void props.run(() => props.client.post(`${props.basePath}/${encoded}/operations/remove`), "Upload client removed")} />
                    </div>
                  </td>
                </tr>
              );
            })}
            {page && props.rows.length === 0 && <EmptyRow colSpan={11} text="No clients." />}
          </tbody>
        </table>
      </TableScroll>
    </section>
    <div aria-label={active ? "Active upload pages" : "Waiting upload pages"}>
      <CursorControls cursor={cursor} nextCursor={page?.meta.nextCursor ?? null} loading={loading} change={change} />
    </div>
    {page
      ? <p class="hint">{page.data.length} {active ? "active" : "waiting"} clients on this page</p>
      : !error && <p class="hint">{active ? "Loading active uploads…" : "Loading queue…"}</p>}
  </>;
}

function UploadPeerInspector(props: { row: UploadRow; client: RestClient; refreshGeneration: number }) {
  const upload = props.row.item;
  const resource = props.row.lane === "active" ? "uploads" : "upload-queue";
  const [detail, setDetail] = useState<Upload | null>(null);
  const [error, setError] = useState("");
  // WHY: page refreshes replace row objects. Keep a slow read alive for the same lane and peer.
  const read = useCallback(async (signal: AbortSignal) => {
    try {
      const result = await props.client.get<Upload>(`${resource}/${encodeSegment(upload.id)}`, signal);
      if (signal.aborted) return;
      setDetail(result);
      setError("");
    } catch (caught) {
      if (!signal.aborted) setError(errorMessage(caught));
    }
  }, [props.client, resource, upload.id]);
  useRefreshRead(upload.id ? read : null, props.refreshGeneration);
  const score = detail ? detail.scoreBreakdown : upload.scoreBreakdown;
  return (
    <section class="panel card">
      <div class="section-title">
        <h2>Peer Slot Inspector</h2>
        <span>{uploadEndpoint(upload)}</span>
      </div>
      {error && <p class="notice alert alert-danger" role="status">
        {detail ? "Upload details are stale." : "Upload details unavailable."} {error}
      </p>}
      <div class="upload-inspector">
        <div class="kv compact">
          <span>Lane</span><strong>{props.row.lane === "active" ? "active upload" : "waiting queue"}</strong>
          <span>State</span><strong>{uploadState(upload)}</strong>
          <span>Queue rank</span><strong>{upload.queueRank ?? ""}</strong>
          <span>Score</span><strong>{score?.score ?? ""}</strong>
          <span>Wait time</span><strong>{formatDurationMs(upload.waitTimeSeconds * 1000)}</strong>
          <span>Speed</span><strong>{formatRate(upload.uploadRateBytesPerSec)}</strong>
          <span>Uploaded</span><strong>{formatBytes(upload.sessionUploadedBytes)}</strong>
          <span>Upload duration</span><strong>{upload.uploadDurationSeconds == null ? "unknown" : formatDurationMs(upload.uploadDurationSeconds * 1000)}</strong>
        </div>
        <div class="kv compact">
          <span>User hash</span><strong>{upload.userHash ?? ""}</strong>
          <span>Client</span><strong>{upload.clientSoftware ?? "unknown"}</strong>
          <span>Endpoint</span><strong>{uploadEndpoint(upload)}</strong>
          <span>LowID</span><strong>{upload.lowId == null ? "unknown" : yesNo(upload.lowId)}</strong>
          <span>Friend slot</span><strong>{yesNo(upload.friendSlot)}</strong>
        </div>
        <div class="kv compact">
          <span>Requested file</span><strong>{upload.requestedFileName ?? ""}</strong>
          <span>File hash</span><strong>{upload.requestedFileHash ?? ""}</strong>
          <span>File size</span><strong>{formatBytes(upload.requestedFileSizeBytes)}</strong>
          <span>Requested parts</span><strong>{uploadParts(upload)}</strong>
        </div>
        {detail || score ? <ScoreBreakdown value={score} />
          : !error && upload.id && <p class="hint">Loading upload details…</p>}
      </div>
    </section>
  );
}

function ScoreBreakdown(props: { value?: Upload["scoreBreakdown"] }) {
  const entries = Object.entries(props.value ?? {});
  return (
    <div class="score-box">
      <h3>Score Breakdown</h3>
      {entries.length === 0 ? (
        <p class="empty">No score breakdown for this peer.</p>
      ) : (
        <div class="score-grid">
          {entries.map(([key, value]) => (
            <div class="score-row" key={key}>
              <span>{key}</span>
              <strong>{formatScoreValue(value)}</strong>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function uploadRowKey(lane: UploadLane, upload: Upload): string {
  return `${lane}:${upload.id}`;
}

function uploadState(upload: Upload): string {
  return upload.uploadState;
}

function uploadSearchText(row: UploadRow): string {
  const upload = row.item;
  return [
    row.lane,
    upload.userHash,
    upload.id,
    upload.clientSoftware,
    upload.address,
    uploadState(upload),
    upload.requestedFileName,
    upload.requestedFileHash,
    uploadParts(upload)
  ].map((value) => String(value ?? "").toLowerCase()).join(" ");
}

function compareUploadRows(left: UploadRow, right: UploadRow, sort: string): number {
  if (sort === "rate") {
    return right.item.uploadRateBytesPerSec - left.item.uploadRateBytesPerSec;
  }
  if (sort === "uploaded") {
    return right.item.sessionUploadedBytes - left.item.sessionUploadedBytes;
  }
  if (sort === "wait") {
    return right.item.waitTimeSeconds - left.item.waitTimeSeconds;
  }
  if (sort === "file") {
    return String(left.item.requestedFileName ?? "").localeCompare(String(right.item.requestedFileName ?? ""));
  }
  return (left.item.queueRank ?? Number.MAX_SAFE_INTEGER) - (right.item.queueRank ?? Number.MAX_SAFE_INTEGER);
}

function topRequestedFile(rows: UploadRow[]): { name: string; count: number } {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const name = row.item.requestedFileName || row.item.requestedFileHash || "";
    if (name) {
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
  }
  const [name = "", count = 0] = [...counts.entries()].sort((left, right) => right[1] - left[1])[0] ?? [];
  return { name: name || "none", count };
}

function formatScoreValue(value: unknown): string {
  if (typeof value === "number") {
    return Number.isInteger(value) ? String(value) : value.toFixed(2);
  }
  if (typeof value === "boolean") {
    return value ? "yes" : "no";
  }
  if (typeof value === "string") {
    return value;
  }
  return JSON.stringify(value ?? "");
}

function clientIdType(lowId?: boolean | null): string {
  return lowId == null ? "—" : lowId ? "Low ID" : "High ID";
}

function peerAddress(address: string, port: number): string {
  return `${address.includes(":") ? `[${address}]` : address}:${port}`;
}

function uploadEndpoint(upload: Upload): string {
  return peerAddress(upload.address, upload.port);
}

function uploadParts(upload: Upload): string {
  return upload.filePartsAvailable == null || upload.filePartsTotal == null
    ? "unknown" : `${upload.filePartsAvailable}/${upload.filePartsTotal}`;
}

type NetworkEndpointRow = {
  key: string;
  kind: string;
  endpoint: string;
  ip: string;
  host: string;
  dnsStatus: string;
  state: string;
  detail: string;
  lastSeen: string;
  bindPolicy: string;
};

type NetworkDownloadSource = DownloadSource & {
  transferHash?: string;
  transferName?: string;
};

export function NetworkHealthView(props: {
  refreshGeneration: number;
  serverStatus: ServerStatus | undefined;
  transfers: DownloadSummary[];
  kad: KadStatus;
  settings: SettingsSnapshot | null;
  client: RestClient;
}) {
  const activeUploads = useUploadPage(props.client, props.refreshGeneration, "uploads", false);
  const waitingUploads = useUploadPage(props.client, props.refreshGeneration, "upload-queue", false);
  const uploads = activeUploads.page?.data;
  const uploadQueue = waitingUploads.page?.data;
  const [nodes, setNodes] = useState<KadNode[]>([]);
  const [nodeCount, setNodeCount] = useState<number>();
  const [sources, setSources] = useState<NetworkDownloadSource[]>([]);
  const [filter, setFilter] = useState("");
  const [selectedKey, setSelectedKey] = useState("");
  const [loadError, setLoadError] = useState("");
  const [serverPage, setServerPage] = useState<CursorPage<ServerItem> | null>(null);
  const [serverCursor, setServerCursor] = useState<string | null>(null);
  const servers = serverPage?.data ?? [];

  useEffect(() => {
    let cancelled = false;
    setServerPage(null);
    void props.client.getPage<ServerItem>(`servers?limit=100${serverCursor ? `&cursor=${encodeURIComponent(serverCursor)}` : ""}`)
      .then((page) => { if (!cancelled) setServerPage(page); })
      .catch((error) => { if (!cancelled) setLoadError(error instanceof Error ? error.message : String(error)); });
    return () => { cancelled = true; };
  }, [props.client, serverCursor]);
  const sourceTargets = useMemo(
    () => props.transfers
      .filter((transfer) => transfer.state !== "completed")
      .slice(0, 12)
      .map((transfer) => ({
        id: transfer.id,
        hash: transfer.hash,
        name: transfer.name
      })),
    [props.transfers]
  );
  const sourceTargetSignature = sourceTargets.map((transfer) => `${transfer.id}:${transfer.name}`).join("|");

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      setLoadError("");
      try {
        const [nodePage, sourcePages] = await Promise.all([
          props.client.get<Page<KadNode>>("kad/nodes?limit=300"),
          Promise.all(
            sourceTargets.map(async (transfer) => {
              try {
                const page = await props.client.getPage<DownloadSource>(`downloads/${transfer.id}/sources?limit=100`);
                return page.data.map((source) => ({
                  ...source,
                  transferHash: transfer.hash,
                  transferName: transfer.name
                }));
              } catch {
                return [] as NetworkDownloadSource[];
              }
            })
          )
        ]);
        if (!cancelled) {
          setNodes(nodePage.items);
          setNodeCount(nodePage.total);
          setSources(sourcePages.flat());
        }
      } catch (caught) {
        if (!cancelled) {
          setLoadError(caught instanceof Error ? caught.message : String(caught));
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [props.client, props.kad.contactCount, props.kad.connected, sourceTargetSignature]);

  const bindPolicy = networkBindPolicy(props.settings);
  const rows = useMemo(
    () => networkEndpointRows(servers, nodes, sources, uploads ?? [], uploadQueue ?? [], bindPolicy),
    [bindPolicy, nodes, servers, uploadQueue, uploads, sources]
  );
  const filteredRows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) {
      return rows;
    }
    return rows.filter((row) => [
      row.kind,
      row.endpoint,
      row.ip,
      row.host,
      row.dnsStatus,
      row.state,
      row.detail,
      row.bindPolicy
    ].some((value) => value.toLowerCase().includes(needle)));
  }, [filter, rows]);
  const selected = filteredRows.find((row) => row.key === selectedKey) ?? filteredRows[0];
  const dnsBlocked = rows.filter((row) => row.dnsStatus === "blockedByBindPolicy").length;
  const dnsFailed = rows.filter((row) => row.dnsStatus === "failed").length;
  const unresolved = rows.filter((row) => !row.host && row.dnsStatus && !["resolved", "not-requested"].includes(row.dnsStatus)).length;

  return (
    <section class="view-stack">
      <section class="view-grid">
        <Metric label="Kad Nodes" value={String(nodeCount ?? props.kad.contactCount ?? "n/a")} />
        <Metric label="Servers" value={`${props.serverStatus?.connected ? 1 : 0}/${props.serverStatus?.serverCount ?? "unknown"}`} />
        <Metric label="Peer Endpoints (page)" value={String(sources.length + (uploads?.length ?? 0) + (uploadQueue?.length ?? 0))} />
        <Metric label="DNS Pending" value={String(unresolved)} />
        <Metric label="DNS Failed" value={String(dnsFailed)} />
        <Metric label="Bind Policy" value={bindPolicy.label} />
      </section>

      <section class="panel card">
        <div class="section-title">
          <h2>Kad Graph</h2>
          <span>{kadConnectionLabel(props.kad)}</span>
        </div>
        <KadGraph nodes={nodes} selectedNodeId={selected?.kind === "Kad" ? selected.key.replace(/^kad:/, "") : ""} onSelect={(nodeId) => setSelectedKey(`kad:${nodeId}`)} />
      </section>

      <section class="panel card">
        <div class="section-title">
          <h2>Network Health</h2>
          <span>{rows.length} endpoints</span>
        </div>
        {(loadError || activeUploads.error || waitingUploads.error) && <div class="notice alert alert-danger">{[loadError, activeUploads.error, waitingUploads.error].filter(Boolean).join(" · ")}</div>}
        <div class="network-summary">
          <div class="kv compact">
            <span>P2P bind</span><strong>{bindPolicy.detail}</strong>
            <span>Hostname lookup</span><strong>{hostnameLookupPolicy(props.settings)}</strong>
            <span>Blocked DNS</span><strong>{dnsBlocked}</strong>
          </div>
          <div class="form-row">
            <input class="form-control" value={filter} placeholder="Filter kind, endpoint, IP, host, DNS, state" onInput={(event) => setFilter(event.currentTarget.value)} />
          </div>
        </div>
        <TableScroll label="Network connections">
          <div class="section-title">
            <span>Server endpoint page</span>
            <CursorControls cursor={serverCursor} nextCursor={serverPage?.meta.nextCursor ?? null}
              loading={!serverPage && !loadError} change={setServerCursor} />
          </div>
          <table class="table table-vcenter card-table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Endpoint</th>
                <th>IP</th>
                <th>Host</th>
                <th>DNS</th>
                <th>State</th>
                <th>Bind</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {filteredRows.map((row) => (
                <tr key={row.key} class={selected?.key === row.key ? "selected-row" : ""} onClick={() => setSelectedKey(row.key)}>
                  <td>{row.kind}</td>
                  <td>{row.endpoint}</td>
                  <td>{row.ip}</td>
                  <td>{row.host}</td>
                  <td><StatusPill value={row.dnsStatus || "not-requested"} /></td>
                  <td><StatusPill value={row.state || "unknown"} /></td>
                  <td>{row.bindPolicy}</td>
                  <td>{row.detail}</td>
                </tr>
              ))}
              {filteredRows.length === 0 && <EmptyRow colSpan={8} text="No endpoints." />}
            </tbody>
          </table>
        </TableScroll>
        {selected && (
          <div class="kv compact detail-split">
            <span>Selected</span><strong>{selected.kind} {selected.endpoint}</strong>
            <span>IP / host</span><strong>{selected.ip} / {selected.host || "unresolved"}</strong>
            <span>DNS state</span><strong>{selected.dnsStatus || "not-requested"}</strong>
            <span>Bind policy</span><strong>{selected.bindPolicy}</strong>
            <span>Last seen</span><strong>{selected.lastSeen}</strong>
            <span>Detail</span><strong>{selected.detail}</strong>
          </div>
        )}
      </section>
    </section>
  );
}

function DiscoveryFileImport(props: { name: "server.met" | "nodes.dat"; client: RestClient; run: RunFunction }) {
  const [file, setFile] = useState<File | null>(null);
  const [sending, setSending] = useState(false);
  const help = useId();
  const invalid = file !== null && (file.size === 0 || file.size > 8192);
  return (
    <form onSubmit={(event) => {
      event.preventDefault();
      if (!file || sending || invalid) return;
      const form = event.currentTarget;
      setSending(true);
      void props.run(async () => {
        const result = await props.client.importDiscovery(props.name, file);
        form.reset();
        setFile(null);
        return result;
      }, (result) => {
        const counts = `${props.name} read ${result.recordsRead} records and accepted ${result.recordsAccepted}.`;
        if (!result.recordsRead) return { text: counts + " Empty list confirmed. Existing records are unchanged.", tone: "info" };
        if (!result.recordsAccepted) return { text: counts + " Choose another list with eligible addresses.", tone: "warning" };
        return { text: counts + (result.bootstrapOnly ? " Kad will use these hints until restart." : "") };
      }).finally(() => setSending(false));
    }}>
      <div class="form-row">
        <label>Local {props.name}
          <input class="form-control" type="file" aria-describedby={help} aria-invalid={invalid}
            disabled={sending} onChange={(event) => setFile(event.currentTarget.files?.[0] ?? null)} />
        </label>
        <button class="btn" type="submit" disabled={!file || sending || invalid}>
          {sending ? "Importing…" : "Import local file"}
        </button>
      </div>
      <small id={help} class={invalid ? "field-error" : ""}>
        {invalid ? "Choose a file between 1 and 8192 bytes." : "Up to 8 KiB. Importing a local file leaves network settings unchanged."}
      </small>
    </form>
  );
}

export function ServersView(props: { status: Status; client: RestClient; run: RunFunction }) {
  const [address, setAddress] = useState("");
  const [port, setPort] = useState("4661");
  const [importUrl, setImportUrl] = useState("https://upd.emule-security.org/server.met");
  const [filter, setFilter] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<{ data: (ServerItem & { id: string })[]; meta: { nextCursor: string | null } } | null>(null);
  const [loading, setLoading] = useState(false);
  const [readError, setReadError] = useState("");
  useEffect(() => {
    let current = true;
    setLoading(true);
    void props.client.getPage<ServerItem & { id: string }>(`servers?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`)
      .then((value) => { if (current) { setPage(value); setReadError(""); } })
      .catch((error) => { if (current) { setPage(null); setReadError(errorMessage(error)); } })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [props.client, props.status, cursor]);
  const servers = page?.data ?? [];
  const serverAddress = address.trim();
  const serverAddressError = endpointAddressError(address, "Address");
  const serverPortError = endpointPortError(port, "Port");
  const serverImportUrlError = urlImportError(importUrl, "server.met URL");
  const serverStatus = props.status.servers;
  const connected = Boolean(serverStatus?.connected ?? servers.some((server) => server.connected));
  const connecting = Boolean(serverStatus?.connecting ?? servers.some((server) => server.connecting));
  const ed2kIdState = connected ? serverStatus?.ed2kIdState ?? "unknown" : "unknown";
  const connectionLabel = connected
    ? ed2kIdState === "high"
      ? "HighID"
      : ed2kIdState === "low"
        ? "LowID"
        : "Connected"
    : connecting
      ? "Connecting"
      : "Disconnected";
  const connectedEd2kId = ed2kIdState === "high"
    ? "HighID"
    : ed2kIdState === "low"
      ? "LowID"
      : "Connected";

  const filteredServers = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) {
      return servers;
    }
    return servers.filter((server) => [
      serverEndpoint(server),
      server.name,
      server.address,
      server.ip,
      server.dynIp,
      server.hostName,
      server.description
    ].some((value) => String(value ?? "").toLowerCase().includes(needle)));
  }, [filter, servers]);
  const selected = useMemo(() => {
    if (!servers.length) {
      return undefined;
    }
    return servers.find((server) => server.id === selectedId) ?? servers[0];
  }, [servers, selectedId]);
  const selectedIsCurrent = selected != null && (
    selected.connected === true
    || selected.current === true
    || serverEndpoint(serverStatus?.currentServer ?? {}) === serverEndpoint(selected)
  );
  const selectedEd2kId = selectedIsCurrent && connected
    ? connectedEd2kId === "Connected" ? "Unknown" : connectedEd2kId
    : "Not connected";

  const createServer = () => {
    const parsedPort = parseEndpointPort(port);
    if (!serverAddress || parsedPort === null) {
      return Promise.resolve();
    }
    return props.client.post("servers", {
      address: serverAddress,
      port: parsedPort,
      priority: "normal",
      static: true
    });
  };

  return (
    <section class="panel card">
      <div class="section-title">
        <h2>Servers</h2>
        <div class="row-actions">
          <button class="btn" type="button" disabled={connected || connecting || servers.length === 0} onClick={() => void props.run(() => props.client.post("servers/operations/connect"), "Server connection started")}><Plug size={15} />Connect</button>
          <button class="btn" type="button" disabled={!connected && !connecting} onClick={() => void props.run(() => props.client.post("servers/operations/disconnect"), "Server disconnected; Kad remains available")}><Ban size={15} />Disconnect</button>
        </div>
      </div>
      <div class="notice alert alert-info" role="status">
        Server network: {connectionLabel}.
        {connected && ed2kIdState === "low" && " Downloads and searches can continue. Check the advertised TCP port in Settings → Network status and allow inbound TCP on that port through your router or VPN."}
        {connected && ed2kIdState === "high" && " The server assigned HighID at login. Check Kad TCP and UDP separately in Settings → Network status."}
        {connected && ed2kIdState === "unknown" && " The server has not supplied a usable eD2K ID state."}
        {!connected && servers.length === 0 && " Import server.met or add a server before connecting."}
      </div>
      <form class="form-row" onSubmit={(event) => {
        event.preventDefault();
        if (!serverAddressError && !serverPortError) {
          void props.run(createServer, "Server added");
        }
      }}>
        <input class="form-control" value={address} placeholder="Address" aria-invalid={serverAddressError ? "true" : "false"} onInput={(event) => setAddress(event.currentTarget.value)} />
        <input class="form-control" value={port} placeholder="Port" inputMode="numeric" aria-invalid={serverPortError ? "true" : "false"} onInput={(event) => setPort(event.currentTarget.value)} />
        <button class="btn" type="submit" disabled={!serverAddress || Boolean(serverAddressError) || Boolean(serverPortError)}><Server size={16} />Add</button>
      </form>
      {serverAddressError && <p class="field-error">{serverAddressError}</p>}
      {serverPortError && <p class="field-error">{serverPortError}</p>}
      <form class="form-row" onSubmit={(event) => {
        event.preventDefault();
        const url = parseUrlImportText(importUrl);
        if (url) {
          void props.run(() => props.client.post("servers/operations/import-met-url", { url }), "server.met imported; the server list is ready");
        }
      }}>
        <input class="form-control" value={importUrl} placeholder="server.met URL" aria-invalid={serverImportUrlError ? "true" : "false"} onInput={(event) => setImportUrl(event.currentTarget.value)} />
        <button class="btn" type="submit" disabled={!importUrl.trim() || Boolean(serverImportUrlError)}><Download size={16} />Import</button>
      </form>
      {serverImportUrlError && <p class="field-error">{serverImportUrlError}</p>}
      <DiscoveryFileImport name="server.met" client={props.client} run={props.run} />
      <div class="form-row">
        <input class="form-control" value={filter} placeholder="Filter endpoint, host, IP, name" onInput={(event) => setFilter(event.currentTarget.value)} />
      </div>
      <CursorControls cursor={cursor} nextCursor={page?.meta.nextCursor ?? null} loading={loading} change={(value) => { setPage(null); setCursor(value); }} />
      <p class="hint">Filter applies to this page. Names are reported by servers.</p>
      {readError && <p role="alert">{readError}</p>}
      <TableScroll label="Servers" pinFirstColumn>
        <table class="table table-vcenter card-table">
          <thead>
            <tr>
              <th>Endpoint</th>
              <th>Host</th>
              <th>IP</th>
              <th>Name</th>
              <th>Status</th>
              <th>Users</th>
              <th>Files</th>
              <th>Ping</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {filteredServers.map((server) => {
              const endpoint = serverEndpoint(server);
              const encoded = encodeSegment(server.id);
              return (
                <tr key={server.id} class={selected?.id === server.id ? "selected-row" : ""} onClick={() => setSelectedId(server.id)}>
                  <td>{endpoint}</td>
                  <td>{hostNameLabel(server)}</td>
                  <td>{server.ip || server.dynIp || ""}</td>
                  <td>{server.name ?? ""}</td>
                  <td><StatusPill value={server.connected ? connectedEd2kId : server.connecting ? "connecting" : server.enabled === false ? "disabled" : server.current ? "current" : "idle"} /></td>
                  <td>{server.users ?? 0}</td>
                  <td>{server.files ?? 0}</td>
                  <td>{server.ping ? `${server.ping} ms` : ""}</td>
                  <td>
                    <div class="row-actions">
                      <Action title="Connect" icon={<Plug size={15} />} onClick={() => void props.run(() => props.client.post(`servers/${encoded}/operations/connect`), "Server connection queued")} />
                      <Action title="Enable" icon={<Play size={15} />} onClick={() => void props.run(() => props.client.patch(`servers/${encoded}`, { enabled: true }), "Server enabled")} />
                      <Action title="Disable" icon={<Pause size={15} />} onClick={() => void props.run(() => props.client.patch(`servers/${encoded}`, { enabled: false }), "Server disabled")} />
                      <Action title="Toggle static" icon={<Save size={15} />} onClick={() => void props.run(() => props.client.patch(`servers/${encoded}`, { static: !server.static }), "Server updated")} />
                    </div>
                  </td>
                </tr>
              );
            })}
            {filteredServers.length === 0 && <EmptyRow colSpan={9} text="No servers." />}
          </tbody>
        </table>
      </TableScroll>
      {selected && (
        <div class="split detail-split">
          <div class="kv compact">
            <span>Configured address</span><strong>{selected.address ?? ""}</strong>
            <span>Resolved IP</span><strong>{selected.ip || ""}</strong>
            <span>Dynamic IP/name</span><strong>{selected.dynIp || ""}</strong>
            <span>Auxiliary ports</span><strong>{selected.auxiliaryPorts?.join(", ") || ""}</strong>
            <span>Hostname</span><strong>{hostNameLabel(selected)}</strong>
            <span>DNS status</span><strong>{selected.hostNameStatus ?? "unknown"}</strong>
            <span>Description</span><strong>{selected.description || ""}</strong>
          </div>
          <div class="kv compact">
            <span>Priority</span><strong>{selected.priority ?? "normal"}</strong>
            <span>Enabled/static</span><strong>{yesNo(selected.enabled !== false)} / {yesNo(selected.static)}</strong>
            <span>Current</span><strong>{yesNo(selected.current)}</strong>
            <span>eD2K ID</span><strong>{selectedEd2kId}</strong>
            <span>Soft/hard files</span><strong>{selected.softFiles ?? 0} / {selected.hardFiles ?? 0}</strong>
            <span>Offer publishing</span><strong>{selected.offerFilesMode ?? "unavailable"}</strong>
            <span>Offer batch/interval</span><strong>{selected.offerFilesBatchMax ?? 0} / {selected.offerFilesMinIntervalMs ?? 0} ms</strong>
            <span>Offer progress</span><strong>{selected.offerFilesPublishedEntries ?? 0} / {(selected.offerFilesPublishedEntries ?? 0) + (selected.offerFilesPendingEntries ?? 0)}</strong>
            <span>Offer fallback</span><strong>{selected.offerFilesFallbackReason ?? ""}</strong>
            <span>Version</span><strong>{selected.version || ""}</strong>
            <span>Obfuscation/UDP flags</span><strong>{selected.obfuscationTcpPort ?? ""} / {selected.udpFlags ?? ""}</strong>
            <span>Failures</span><strong>{selected.failedCount ?? 0}</strong>
          </div>
        </div>
      )}
    </section>
  );
}

export function KadView(props: { kad: KadStatus; client: RestClient; run: RunFunction }) {
  const [bootstrapAddress, setBootstrapAddress] = useState("");
  const [bootstrapPort, setBootstrapPort] = useState("4662");
  const [importUrl, setImportUrl] = useState("https://upd.emule-security.org/nodes.dat");
  const [nodes, setNodes] = useState<KadNode[]>([]);
  const [filter, setFilter] = useState("");
  const [selectedNodeId, setSelectedNodeId] = useState("");
  const bootstrapAddressValue = bootstrapAddress.trim();
  const bootstrapAddressError = endpointAddressError(bootstrapAddress, "Bootstrap address");
  const bootstrapPortError = endpointPortError(bootstrapPort, "Bootstrap port");
  const kadImportUrlError = urlImportError(importUrl, "nodes.dat URL");

  const [refresh, setRefresh] = useState(0);
  const [nodeError, setNodeError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    void props.client.get<Page<KadNode>>("kad/nodes?limit=100", controller.signal)
      .then((page) => {
        if (controller.signal.aborted) return;
        setNodes(page.items);
        setNodeError("");
      })
      .catch((error) => {
        if (!controller.signal.aborted) setNodeError(errorMessage(error));
      });
    return () => controller.abort();
  }, [props.client, props.kad.contactCount, props.kad.connected, refresh]);

  const filteredNodes = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) {
      return nodes;
    }
    return nodes.filter((node) => [
      node.nodeId,
      node.ip,
      node.hostName,
      node.contactType,
      node.udpPort,
      node.tcpPort
    ].some((value) => String(value ?? "").toLowerCase().includes(needle)));
  }, [filter, nodes]);
  const selected = filteredNodes.find((node) => node.nodeId === selectedNodeId) ?? filteredNodes[0];

  return (
    <section class="panel card">
      <div class="section-title">
        <h2>Kad</h2>
        <div class="row-actions">
          <button class="btn" type="button" onClick={() => setRefresh((value) => value + 1)}><RefreshCw size={15} />Refresh</button>
          <button class="btn" type="button" disabled={Boolean(props.kad.running || props.kad.operationQueued)}
            onClick={() => void props.run(() => props.client.post<KadStatus>("kad/operations/start"), (result) => {
              if (result.blockedByVpnGuard) return { text: "Kad is waiting for VPN Guard.", tone: "warning" };
              if (result.operationQueued) return { text: "Kad start queued.", tone: "info" };
              if (!result.running) return { text: "Kad is still stopped. Check network settings.", tone: "warning" };
              return { text: result.alreadyRunning ? "Kad is already running." : "Kad started." };
            })}><Play size={15} />Start</button>
          <button class="btn" type="button" disabled={!props.kad.running} onClick={() => void props.run(() => props.client.post("kad/operations/stop"), "Kad stopped; the server connection remains available")}><Pause size={15} />Stop</button>
          <button class="btn" type="button" disabled={!props.kad.running} onClick={() => void props.run(() => props.client.post("kad/operations/recheck-firewall"), "Kad firewall recheck started")}><Shield size={15} />Recheck</button>
        </div>
      </div>
      <div class="notice alert alert-info" role="status">
        Kad network: {kadConnectionLabel(props.kad)}.
        {!props.kad.running && " You can import nodes.dat before starting Kad. Bootstrap-only hints last until the daemon restarts."}
      </div>
      <div class="kv compact">
        <span>Running</span>
        <strong>{props.kad.running ? "yes" : "no"}</strong>
        <span>Connected</span>
        <strong>{props.kad.connected ? "yes" : "no"}</strong>
        <span>UDP firewall</span>
        <strong>{props.kad.firewallState ?? "unknown"}</strong>
        <span>Bootstrapping</span>
        <strong>{yesNo(props.kad.bootstrapping)}</strong>
        <span>Contacts</span>
        <strong>{props.kad.contactCount ?? props.kad.nodes ?? "n/a"}</strong>
        <span>Users/files</span>
        <strong>{props.kad.users ?? "n/a"} / {props.kad.files ?? "n/a"}</strong>
        <span>Keywords</span>
        <strong>{props.kad.indexedKeywords ?? "n/a"}</strong>
        <span>Sources</span>
        <strong>{props.kad.indexedSources ?? "n/a"}</strong>
      </div>
      <form class="form-row" onSubmit={(event) => {
        event.preventDefault();
        const url = parseUrlImportText(importUrl);
        if (url) {
          void props.run(() => props.client.post("kad/operations/import-nodes-url", { url }), "Kad list imported. Bootstrap-only hints last until the daemon restarts.");
        }
      }}>
        <input class="form-control" value={importUrl} placeholder="nodes.dat URL" aria-invalid={kadImportUrlError ? "true" : "false"} onInput={(event) => setImportUrl(event.currentTarget.value)} />
        <button class="btn" type="submit" disabled={!importUrl.trim() || Boolean(kadImportUrlError)}><Download size={16} />Import</button>
      </form>
      {kadImportUrlError && <p class="field-error">{kadImportUrlError}</p>}
      <DiscoveryFileImport name="nodes.dat" client={props.client} run={props.run} />
      <form class="form-row" onSubmit={(event) => {
        event.preventDefault();
        const parsedPort = parseEndpointPort(bootstrapPort);
        if (bootstrapAddressValue && !bootstrapAddressError && parsedPort !== null) {
          void props.run(() => props.client.post("kad/operations/bootstrap", { address: bootstrapAddressValue, port: parsedPort }), "Kad bootstrap started");
        }
      }}>
        <input class="form-control" value={bootstrapAddress} placeholder="Bootstrap address" aria-invalid={bootstrapAddressError ? "true" : "false"} onInput={(event) => setBootstrapAddress(event.currentTarget.value)} />
        <input class="form-control" value={bootstrapPort} inputMode="numeric" placeholder="Port" aria-invalid={bootstrapPortError ? "true" : "false"} onInput={(event) => setBootstrapPort(event.currentTarget.value)} />
        <button class="btn" type="submit" disabled={!bootstrapAddressValue || Boolean(bootstrapAddressError) || Boolean(bootstrapPortError)}><Plug size={16} />Bootstrap</button>
      </form>
      {bootstrapAddressError && <p class="field-error">{bootstrapAddressError}</p>}
      {bootstrapPortError && <p class="field-error">{bootstrapPortError}</p>}
      <div class="form-row">
        <input class="form-control" value={filter} placeholder="Filter Kad node, IP, host, state" onInput={(event) => setFilter(event.currentTarget.value)} />
      </div>
      {nodeError && <div class="notice alert alert-warning" role="alert">
        Could not refresh Kad nodes. {nodes.length > 0 && "Showing the last list. "}{nodeError}
      </div>}
      <TableScroll label="Kad nodes" pinFirstColumn>
        <table class="table table-vcenter card-table">
          <thead>
            <tr>
              <th>IP</th>
              <th>Host</th>
              <th>UDP/TCP</th>
              <th>Version</th>
              <th>State</th>
              <th>Verified</th>
              <th>Flags</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {filteredNodes.map((node) => (
              <tr key={node.nodeId ?? `${node.ip}:${node.udpPort}`} class={selected && selected.nodeId === node.nodeId ? "selected-row" : ""} onClick={() => setSelectedNodeId(node.nodeId ?? "")}>
                <td>{node.ip ?? ""}</td>
                <td>{hostNameLabel(node)}</td>
                <td>{node.udpPort ?? 0} / {node.tcpPort ?? 0}</td>
                <td>{node.kadVersion ?? 0}</td>
                <td><StatusPill value={node.contactType ?? "unknown"} /></td>
                <td>{yesNo(node.verified)}</td>
                <td>{node.udpKeyKnown ? "key " : ""}{node.bootstrap ? "boot " : ""}{node.udpFirewalled ? "udp-fw " : ""}{node.tcpFirewalled ? "tcp-fw" : ""}</td>
                <td>{shortTime(node.lastSeen)}</td>
              </tr>
            ))}
            {filteredNodes.length === 0 && <EmptyRow colSpan={8} text={nodes.length ? "No matching Kad nodes." : nodeError ? "Kad nodes unavailable." : "No Kad nodes."} />}
          </tbody>
        </table>
      </TableScroll>
      {selected && (
        <div class="split detail-split">
          <div class="kv compact">
            <span>Node ID</span><strong>{selected.nodeId ?? ""}</strong>
            <span>IP</span><strong>{selected.ip ?? ""}</strong>
            <span>Hostname</span><strong>{hostNameLabel(selected)}</strong>
            <span>DNS status</span><strong>{selected.hostNameStatus ?? "unknown"}</strong>
            <span>UDP/TCP ports</span><strong>{selected.udpPort ?? 0} / {selected.tcpPort ?? 0}</strong>
            <span>Kad version</span><strong>{selected.kadVersion ?? 0}</strong>
          </div>
          <div class="kv compact">
            <span>Contact type</span><strong>{selected.contactType ?? "unknown"}</strong>
            <span>Probe type</span><strong>{selected.probeType ?? 0}</strong>
            <span>Verified</span><strong>{yesNo(selected.verified)}</strong>
            <span>UDP key known</span><strong>{yesNo(selected.udpKeyKnown)}</strong>
            <span>Hello source UDP</span><strong>{selected.helloSourceUdpPort ?? ""}</strong>
            <span>Created / last seen</span><strong>{shortTime(selected.createdAt)} / {shortTime(selected.lastSeen)}</strong>
          </div>
        </div>
      )}
    </section>
  );
}

function KadGraph(props: { nodes: KadNode[]; selectedNodeId?: string; onSelect: (nodeId: string) => void }) {
  const visible = props.nodes.slice(0, 120);
  const width = 760;
  const height = 340;
  const centerX = width / 2;
  const centerY = height / 2;
  const radiusX = 310;
  const radiusY = 122;
  const points = visible.map((node, index) => {
    const angle = visible.length > 0 ? (Math.PI * 2 * index) / visible.length - Math.PI / 2 : 0;
    const verifiedOffset = node.verified ? 0 : -28;
    return {
      node,
      x: centerX + Math.cos(angle) * (radiusX + verifiedOffset),
      y: centerY + Math.sin(angle) * (radiusY + verifiedOffset * 0.45),
      selected: node.nodeId === props.selectedNodeId
    };
  });
  return (
    <div class="kad-graph-wrap">
      <svg class="kad-graph" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Kad routing contact graph">
        <rect x="0" y="0" width={width} height={height} rx="8" />
        <g class="kad-graph-edges">
          {points.map((point) => (
            <line key={`edge-${point.node.nodeId ?? `${point.node.ip}:${point.node.udpPort}`}`} x1={centerX} y1={centerY} x2={point.x} y2={point.y} />
          ))}
        </g>
        <g class="kad-graph-self">
          <circle cx={centerX} cy={centerY} r="18" />
          <text x={centerX} y={centerY + 4} text-anchor="middle">self</text>
        </g>
        <g>
          {points.map((point) => {
            const nodeId = point.node.nodeId ?? `${point.node.ip}:${point.node.udpPort}`;
            const className = [
              "kad-graph-node",
              point.node.verified ? "verified" : "unverified",
              point.node.bootstrap ? "bootstrap" : "",
              point.node.udpFirewalled || point.node.tcpFirewalled ? "firewalled" : "",
              point.selected ? "selected" : ""
            ].filter(Boolean).join(" ");
            return (
              <g key={nodeId} class={className} onClick={() => props.onSelect(nodeId)}>
                <circle cx={point.x} cy={point.y} r={point.selected ? 8 : 5.5} />
                <title>{`${point.node.ip ?? ""}:${point.node.udpPort ?? ""} ${point.node.contactType ?? ""}`}</title>
              </g>
            );
          })}
        </g>
      </svg>
      <div class="graph-legend">
        <span><i class="legend-dot verified" />Verified</span>
        <span><i class="legend-dot unverified" />Unverified</span>
        <span><i class="legend-dot bootstrap" />Bootstrap</span>
        <span><i class="legend-dot firewalled" />Firewalled</span>
      </div>
    </div>
  );
}

function networkEndpointRows(
  servers: ServerItem[],
  nodes: KadNode[],
  sources: NetworkDownloadSource[],
  uploads: Upload[],
  uploadQueue: Upload[],
  bindPolicy: { label: string; detail: string }
): NetworkEndpointRow[] {
  const rows: NetworkEndpointRow[] = [];
  for (const server of servers) {
    const endpoint = serverEndpoint(server);
    rows.push({
      key: `server:${endpoint}`,
      kind: "eD2K Server",
      endpoint,
      ip: server.ip || server.dynIp || server.address || "",
      host: server.hostName ?? "",
      dnsStatus: server.hostNameStatus ?? (server.hostName ? "resolved" : "not-requested"),
      state: server.connected ? "connected" : server.connecting ? "connecting" : server.enabled === false ? "disabled" : "idle",
      detail: server.name || server.description || `${server.users ?? 0} users / ${server.files ?? 0} files`,
      lastSeen: server.ping ? `${server.ping} ms ping` : "",
      bindPolicy: bindPolicy.label
    });
  }
  for (const node of nodes) {
    const endpoint = `${node.ip ?? ""}:${node.udpPort ?? ""}`;
    rows.push({
      key: `kad:${node.nodeId ?? endpoint}`,
      kind: "Kad",
      endpoint,
      ip: node.ip ?? "",
      host: node.hostName ?? "",
      dnsStatus: node.hostNameStatus ?? (node.hostName ? "resolved" : "not-requested"),
      state: node.contactType ?? "unknown",
      detail: `v${node.kadVersion ?? 0} ${node.verified ? "verified" : "unverified"}${node.bootstrap ? " bootstrap" : ""}`,
      lastSeen: shortTime(node.lastSeen),
      bindPolicy: bindPolicy.label
    });
  }
  for (const source of sources) {
    rows.push(peerEndpointRow("Transfer Source", `source:${source.transferHash ?? ""}:${source.id}`, source, bindPolicy, source.transferName ?? source.requestedFileName ?? ""));
  }
  for (const upload of uploads) {
    rows.push(peerEndpointRow("Upload", `upload:${upload.id}`, upload, bindPolicy, upload.requestedFileName ?? ""));
  }
  for (const peer of uploadQueue) {
    rows.push(peerEndpointRow("Upload Queue", `queue:${peer.id}`, peer, bindPolicy, peer.requestedFileName ?? ""));
  }
  return rows;
}

function peerEndpointRow(kind: string, key: string, peer: DownloadSource | Upload, bindPolicy: { label: string; detail: string }, detail: string): NetworkEndpointRow {
  const address = stringField(peer, "address");
  const port = numberField(peer, "port");
  return {
    key,
    kind,
    endpoint: address && port ? `${address}:${port}` : address,
    ip: address,
    host: "",
    dnsStatus: "not-exposed",
    state: stringField(peer, "uploadState") || stringField(peer, "downloadState") || "unknown",
    detail: detail || stringField(peer, "userName") || stringField(peer, "clientSoftware"),
    lastSeen: "",
    bindPolicy: bindPolicy.label
  };
}

function networkBindPolicy(settings: SettingsSnapshot | null): { label: string; detail: string } {
  const network = recordField(settings?.data.effective, "network");
  const p2p = recordField(network, "p2p");
  const bindIp = stringField(p2p, "bindIp");
  const bindInterface = stringField(p2p, "bindInterface");
  if (bindIp || bindInterface) {
    return {
      label: "bound",
      detail: [bindInterface && `interface ${bindInterface}`, bindIp && `IP ${bindIp}`].filter(Boolean).join(", ")
    };
  }
  return { label: "unbound", detail: "No P2P bind IP/interface configured" };
}

function hostnameLookupPolicy(settings: SettingsSnapshot | null): string {
  const lookup = recordField(recordField(settings?.data.effective, "network"), "hostnameLookup");
  const enabled = boolField(lookup, "enabled");
  const servers = arrayField(lookup, "dnsServers");
  if (!enabled) {
    return "disabled";
  }
  return servers.length ? `enabled via ${servers.join(", ")}` : "enabled without DNS servers";
}

function serverEndpoint(server: ServerItem): string {
  return server.endpoint ?? server.id ?? `${server.address ?? ""}:${server.port ?? ""}`;
}

function hostNameLabel(item: { hostName?: string | null; hostNameStatus?: string | null; hostNameError?: string | null }): string {
  if (item.hostName) {
    return item.hostName;
  }
  if (item.hostNameStatus && item.hostNameStatus !== "unknown") {
    return item.hostNameStatus;
  }
  return "";
}

function yesNo(value: unknown): string {
  return value === true ? "yes" : "no";
}

function shortTime(value?: number | null): string {
  if (value == null) {
    return "";
  }
  const date = new Date(value * 1000);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return date.toLocaleString();
}

export function CategoriesView(props: { client: RestClient; run: RunFunction; refreshGeneration: number }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<CursorPage<Category> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [name, setName] = useState("");
  const [tempDir, setTempDir] = useState("");
  const [destinationDir, setDestinationDir] = useState("");
  const [comment, setComment] = useState("");
  const read = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    try {
      const value = await readCategoryPage(props.client, cursor, signal);
      if (signal.aborted) return;
      setPage(value);
      setError("");
    } catch (caught) {
      if (!signal.aborted) setError(errorMessage(caught));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [props.client, cursor]);
  useRefreshRead(read, props.refreshGeneration);
  const changePage = (next: string | null) => {
    setPage(null);
    setError("");
    setCursor(next);
  };
  const nameError = identityNameError(name);
  const create = async () => {
    await props.client.post("categories", { name, tempDir: tempDir || null, destinationDir: destinationDir || null, comment });
    setName(""); setTempDir(""); setDestinationDir(""); setComment("");
  };
  return <section class="panel card">
    <div class="section-title"><h2>Categories</h2>
      {page && <span>{page.data.length} on this page</span>}
      <UpdateWarning message={page ? error : ""} />
      <CursorControls cursor={cursor} nextCursor={page?.meta.hasMore ? page.meta.nextCursor : null}
        loading={loading} change={changePage} />
    </div>
    <form class="form-row" onSubmit={(event) => { event.preventDefault(); if (!nameError && name) void props.run(create, "Category created"); }}>
      <input class="form-control" value={name} placeholder="Name" onInput={(event) => setName(event.currentTarget.value)} />
      <input class="form-control" value={tempDir} placeholder="Temporary directory" onInput={(event) => setTempDir(event.currentTarget.value)} />
      <input class="form-control" value={destinationDir} placeholder="Destination directory" onInput={(event) => setDestinationDir(event.currentTarget.value)} />
      <input class="form-control" value={comment} placeholder="Comment" onInput={(event) => setComment(event.currentTarget.value)} />
      <button class="btn" type="submit" disabled={!name || Boolean(nameError)}><FolderPlus size={16} />Add</button>
    </form>
    {nameError && <p class="field-error">{nameError}</p>}
    {!page && (error ? <p role="alert">{error}</p> : <p role="status">Loading…</p>)}
    <TableScroll label="Categories"><table class="table table-vcenter card-table">
      <thead><tr><th>Name</th><th>Temporary directory</th><th>Destination directory</th><th>Comment</th><th>Actions</th></tr></thead>
      <tbody>{page?.data.map((category) => <CategoryRow key={category.name} category={category} client={props.client} run={props.run}
        onSaved={(saved) => setPage((current) => current && {
          ...current, data: current.data.map((row) => row.name === saved.name ? saved : row),
        })} />)}
      {page?.data.length === 0 && <EmptyRow colSpan={5} text={cursor ? "No categories on this page." : "No categories."} />}</tbody>
    </table></TableScroll>
  </section>;
}

type CategoryEdit = Partial<Omit<Category, "name">>;

function CategoryRow(props: { category: Category; client: RestClient; run: RunFunction; onSaved: (category: Category) => void }) {
  const [draft, setDraft] = useState<CategoryEdit>({});
  const [saving, setSaving] = useState(false);
  const { category } = props;
  const path = `categories/${encodeURIComponent(category.name)}`;
  const edit = <K extends keyof CategoryEdit,>(field: K, value: Category[K]) => {
    setDraft((current) => {
      const next = { ...current, [field]: value };
      if (value === category[field]) delete next[field];
      return next;
    });
  };
  const save = async () => {
    setSaving(true);
    try {
      props.onSaved(await props.client.patch<Category>(path, draft));
      setDraft({});
    } finally {
      setSaving(false);
    }
  };
  return <tr>
    <td>{category.name}</td>
    <td><input class="form-control" aria-label={`Temporary directory for ${category.name}`} disabled={saving}
      value={(draft.tempDir === undefined ? category.tempDir : draft.tempDir) ?? ""}
      onInput={(event) => edit("tempDir", event.currentTarget.value || null)} /></td>
    <td><input class="form-control" aria-label={`Destination directory for ${category.name}`} disabled={saving}
      value={(draft.destinationDir === undefined ? category.destinationDir : draft.destinationDir) ?? ""}
      onInput={(event) => edit("destinationDir", event.currentTarget.value || null)} /></td>
    <td><input class="form-control" aria-label={`Comment for ${category.name}`} disabled={saving}
      value={draft.comment ?? category.comment} onInput={(event) => edit("comment", event.currentTarget.value)} /></td>
    <td><div class="row-actions">
      <Action title="Save" icon={<Save size={15} />} disabled={saving || Object.keys(draft).length === 0}
        onClick={() => void props.run(save, "Category saved")} />
      <Action title="Delete" icon={<Trash2 size={15} />} disabled={saving} onClick={() => { if (window.confirm("Delete this category? Its downloads will become uncategorized.")) void props.run(() => props.client.delete(path), "Category deleted"); }} />
    </div></td>
  </tr>;
}

type KnownPeer = {
  id: string;
  userHash: string;
  endpoint: string;
  friendName: string | null;
  connected: boolean;
  browseAvailable: boolean;
  lastSeenAt: number;
  lastAttemptAt: number | null;
  lastAttemptStatus: PeerBrowsePage["status"] | null;
  lastSuccessfulAt: number | null;
};

function WelcomePeers(props: { client: RestClient; hash?: string; onBrowse: (peer: KnownPeer) => void }) {
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1];
  const [page, setPage] = useState<CursorPage<KnownPeer> | null>(null);
  const [error, setError] = useState("");
  const visible = useContext(PageVisible);
  useEffect(() => {
    if (!visible) return;
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const query = new URLSearchParams({ limit: "50" });
    if (cursor) query.set("cursor", cursor);
    if (props.hash) query.set("userHash", props.hash);
    const read = async () => {
      try {
        const value = await props.client.getPage<KnownPeer>(`peers?${query}`, signal);
        if (!signal.aborted) {
          setPage(value);
          setError("");
        }
      } catch (caught) {
        if (!signal.aborted) setError(errorMessage(caught));
      } finally {
        if (!signal.aborted) timer = setTimeout(() => void read(), 5_000);
      }
    };
    void read();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [visible, props.client, props.hash, cursor]);
  const navigate = (history: (string | null)[]) => {
    setPage(null);
    setError("");
    setCursors(history);
  };
  const next = page?.meta.nextCursor;
  return <section class="panel card">
    <div class="section-title"><h2>{props.hash ? "Friend connections" : "Known Clients"}</h2>
      <div class="row-actions">
        <button type="button" class="btn" disabled={cursors.length <= 1} onClick={() => navigate(cursors.slice(0, -1))}>Previous</button>
        <button type="button" class="btn" disabled={!next} onClick={() => { if (next) navigate([...cursors, next]); }}>Next</button>
      </div>
    </div>
    {error && <p class="notice" role="alert">{error}</p>}
    <TableScroll label="Known clients" pinFirstColumn><table class="table table-vcenter card-table">
      <thead><tr><th>Peer</th><th>Connection</th><th>Last seen</th><th>Last attempt</th><th>Last successful browse</th><th>Shared files</th></tr></thead>
      <tbody>{page?.data.map((peer) => <tr key={peer.id}>
        <td>{peer.friendName || peer.endpoint}<br />{peer.userHash}</td>
        <td>{peer.connected ? "Connected" : "Offline"}</td>
        <td>{new Date(peer.lastSeenAt * 1000).toLocaleString()}</td>
        <td>{peer.lastAttemptAt === null ? "—" : new Date(peer.lastAttemptAt * 1000).toLocaleString()}
          {peer.lastAttemptStatus && <><br />{peerBrowseStatus[peer.lastAttemptStatus]}</>}</td>
        <td>{peer.lastSuccessfulAt === null ? "—" : new Date(peer.lastSuccessfulAt * 1000).toLocaleString()}</td>
        <td>{peer.browseAvailable || peer.lastSuccessfulAt !== null
          ? <button type="button" class="btn" onClick={() => props.onBrowse(peer)}>{peer.lastSuccessfulAt === null ? "Browse" : "View saved files"}</button>
          : "No browsable session or direct route"}</td>
      </tr>)}
      {page?.data.length === 0 && <EmptyRow colSpan={6} text="No remembered connections." />}</tbody>
    </table></TableScroll>
  </section>;
}

export function FriendsView(props: { refreshGeneration: number; client: RestClient; run: RunFunction }) {
  const [view, setView] = useState<"known" | "friends">("known");
  const [friends, setFriends] = useState<Friend[]>([]);
  const [friendsError, setFriendsError] = useState("");
  const readFriends = useCallback(async (signal: AbortSignal) => {
    try {
      const page = await props.client.get<Page<Friend>>("friends", signal);
      if (signal.aborted) return;
      setFriends(page.items ?? []);
      setFriendsError("");
    } catch (caught) {
      if (!signal.aborted) setFriendsError(errorMessage(caught));
    }
  }, [props.client]);
  useRefreshRead(view === "friends" ? readFriends : null, props.refreshGeneration);
  const [friendHash, setFriendHash] = useState("");
  const [browsePeer, setBrowsePeer] = useState<KnownPeer | null>(null);
  const [userHash, setUserHash] = useState("");
  const [name, setName] = useState("");
  const [browseKeySha256, setBrowseKeySha256] = useState("");
  const userHashError = friendUserHashError(userHash);
  const nameError = friendNameError(name);
  const fingerprint = browseKeySha256.trim();
  const fingerprintError = fingerprint.length > 0 && !/^[a-fA-F0-9]{64}$/.test(fingerprint);
  const create = async () => {
    const normalizedUserHash = userHash.trim();
    if (!normalizedUserHash || userHashError || nameError || fingerprintError) {
      return;
    }
    await props.client.post("friends", {
      userHash: normalizedUserHash, name: name || undefined, browseKeySha256: fingerprint || undefined,
    });
    setUserHash("");
    setName("");
    setBrowseKeySha256("");
  };
  return (
    <>
    <nav class="row-actions" aria-label="Peer views">
      <button type="button" class="btn" aria-pressed={view === "known"} onClick={() => setView("known")}>Known Clients</button>
      <button type="button" class="btn" aria-pressed={view === "friends"} onClick={() => setView("friends")}>Friends</button>
    </nav>
    {browsePeer && <SourceBrowsePanel key={`${browsePeer.id}:${browsePeer.lastSuccessfulAt}`} client={props.client}
      path={`peers/${encodeSegment(browsePeer.id)}/operations/browse`}
      peer={browsePeer.friendName || browsePeer.endpoint}
      snapshot={browsePeer.lastSuccessfulAt === null ? undefined : `peers/${encodeSegment(browsePeer.id)}/browse-snapshot`}
      canBrowse={browsePeer.browseAvailable} close={() => setBrowsePeer(null)} />}
    {view === "known" ? <WelcomePeers client={props.client} onBrowse={setBrowsePeer} /> :
    <>
    <section class="panel card">
      <div class="section-title">
        <h2>Friends</h2>
        <span>{friends.length} peers</span>
      </div>
      {friendsError && <p class="notice" role="alert">{friendsError}</p>}
      <form class="form-row" onSubmit={(event) => {
        event.preventDefault();
        void props.run(create, "Friend added");
      }}>
        <input class="form-control" value={userHash} placeholder="User hash" aria-invalid={userHashError ? "true" : "false"} onInput={(event) => setUserHash(event.currentTarget.value)} />
        <input class="form-control" value={name} placeholder="Name" aria-invalid={nameError ? "true" : "false"} onInput={(event) => setName(event.currentTarget.value)} />
        <input class="form-control" value={browseKeySha256} placeholder="Trusted SecureIdent key fingerprint" aria-label="Trusted SecureIdent key fingerprint (optional)" aria-invalid={fingerprintError} onInput={(event) => setBrowseKeySha256(event.currentTarget.value)} />
        <button class="btn" type="submit" disabled={!userHash.trim() || Boolean(userHashError) || Boolean(nameError) || fingerprintError}><UserPlus size={16} />Add</button>
      </form>
      {userHashError && <p class="field-error">{userHashError}</p>}
      {nameError && <p class="field-error">{nameError}</p>}
      {fingerprintError && <p class="field-error">Enter 64 hexadecimal characters for the trusted fingerprint.</p>}
      <TableScroll label="Friends" pinFirstColumn>
        <table class="table table-vcenter card-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>User hash</th>
              <th>Address</th>
              <th>Last seen</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {friends.map((friend) => {
              const hash = friend.userHash ?? "";
              return (
                <tr key={hash}>
                  <td>{friend.name ?? ""}</td>
                  <td>{hash}</td>
                  <td>{friend.address ?? ""}{friend.port ? `:${friend.port}` : ""}</td>
                  <td>{friend.lastSeen == null ? "" : new Date(friend.lastSeen * 1000).toLocaleString()}</td>
                  <td><button type="button" class="btn" onClick={() => setFriendHash(hash)}>Show connections</button>
                    <Action title="Delete" icon={<Trash2 size={15} />} onClick={() => void props.run(() => props.client.delete(`friends/${hash}`), "Friend deleted")} /></td>
                </tr>
              );
            })}
            {!friendsError && friends.length === 0 && <EmptyRow colSpan={5} text="No friends." />}
          </tbody>
        </table>
      </TableScroll>
    </section>
    {friendHash && <WelcomePeers key={friendHash} client={props.client} hash={friendHash} onBrowse={setBrowsePeer} />}
    </>}
    </>
  );
}

function recordField(object: Record<string, unknown> | undefined, key: string): Record<string, unknown> {
  const value = object?.[key];
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function arrayField(object: Record<string, unknown> | undefined, key: string): string[] {
  const value = object?.[key];
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

const TRANSFER_ADD_LINK_TEXT_ERROR = "Each transfer link must start with ed2k://, contain no whitespace or control characters, and be at most 2048 characters.";
const URL_IMPORT_TEXT_ERROR = "must start with http:// or https://, include a host, contain no whitespace or control characters, and be at most 2048 characters.";

function transferLinksFromText(value: string): string[] {
  return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function transferLinksValidationError(value: string): string | undefined {
  const links = transferLinksFromText(value);
  if (links.length === 0) {
    return undefined;
  }
  if (links.length > 100) {
    return "Add links accepts at most 100 eD2K links.";
  }
  if (!links.some(isEd2kFileLink)) {
    return TRANSFER_ADD_LINK_TEXT_ERROR;
  }
  return undefined;
}

function parseUrlImportText(value: string): string | null {
  const normalized = value.trim();
  if (!normalized) {
    return null;
  }
  return normalized.length <= 2048
    && /^[hH][tT][tT][pP][sS]?:\/\/[^\s/?#\u0000-\u001f\u007f-\u009f][^\s\u0000-\u001f\u007f-\u009f]*$/.test(normalized)
    ? normalized
    : null;
}

function displayPath(value: string | null | undefined): string {
  if (!value) {
    return "";
  }
  if (value.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${value.slice("\\\\?\\UNC\\".length)}`;
  }
  if (value.startsWith("\\\\?\\")) {
    const rest = value.slice("\\\\?\\".length);
    if (rest[1] === ":") {
      return rest;
    }
  }
  return value;
}

function urlImportError(value: string, label: string): string | undefined {
  return value.trim() && parseUrlImportText(value) === null ? `${label} ${URL_IMPORT_TEXT_ERROR}` : undefined;
}

function friendUserHashError(value: string): string | undefined {
  const normalized = value.trim();
  if (!normalized) {
    return undefined;
  }
  return /^[0-9a-f]{32}$/.test(normalized) ? undefined : "User hash must be a 32-character lowercase hex string.";
}

function friendNameError(value: string): string | undefined {
  if (!value) {
    return undefined;
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    return "Friend name must not contain control characters.";
  }
  return value.length <= 128 ? undefined : "Friend name must be at most 128 characters.";
}





export function normalizeSearchQuery(value: string): string {
  return value.split(/[ \t\n\r\f]+/).filter(Boolean).join(" ");
}

function searchSizeValidationError(min: string, max: string): string | undefined {
  const maximum = 18446744073709551615n;
  for (const value of [min, max]) {
    if (value && (!/^(0|[1-9][0-9]{0,19})(?![\s\S])/.test(value) || BigInt(value) > maximum)) {
      return "Enter a byte count from 0 to 18446744073709551615 without leading zeros.";
    }
  }
  return min && max && BigInt(max) < BigInt(min) ? "Maximum bytes must be at least minimum bytes." : undefined;
}

export function searchQueryValidationError(value: string): string | undefined {
  const normalized = normalizeSearchQuery(value);
  if (!normalized) {
    return undefined;
  }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(normalized)) {
    return "Search query must not contain control characters.";
  }
  return normalized.length <= 160 ? undefined : "Search query must be at most 160 UTF-16 code units after whitespace normalization.";
}

function sharedRootPathError(value: string): string | undefined {
  return value && !value.trim() ? "Folder path must not be empty." : undefined;
}

function endpointAddressError(value: string, label: string): string | undefined {
  return value && !value.trim() ? `${label} must not be empty.` : undefined;
}

function optionalPort(value: string): number | null {
  const trimmed = value.trim();
  return trimmed ? Number(trimmed) : null;
}

function parseEndpointPort(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const port = Number(trimmed);
  return port >= 1 && port <= 65535 ? port : null;
}

function endpointPortError(value: string, label: string): string | undefined {
  return parseEndpointPort(value) === null ? `${label} must be between 1 and 65535.` : undefined;
}



export type EventStreamStatus = {
  mode: "polling" | "connecting" | "streaming" | "reconnecting";
  enabled: boolean;
  connected: boolean;
  lastEventId?: string;
  lastEventType?: string;
  lastEventAt?: string;
  reconnectAttempts: number;
  lastError?: string;
  pollIntervalMs: number;
  retryIntervalMs: number;
};

const publicationLimits: Record<KadPublishCoverage["limitingFactor"], string> = {
  none: "available capacity",
  host: "host resources",
  operator: "the configured packet limit",
  upload: "the upload budget",
  contacts: "available contacts",
  destinationWindow: "the destination pacing window",
  slots: "concurrent lookup slots",
  pressure: "recent network pressure"
};

function KadPublication({ coverage }: { coverage: KadPublishCoverage }) {
  const count = (value: number) => `${coverage.countsTruncated ? "≥" : ""}${value}`;
  const limit = publicationLimits[coverage.limitingFactor] ?? "available capacity";
  return (
    <section class="panel card" aria-labelledby="publication-heading">
      <div class="section-title"><h2 id="publication-heading">Kad publication</h2></div>
      <p>
        {coverage.eligibleFiles} eligible files{coverage.indexComplete ? "." : " so far. Indexing is in progress."}
        {" "}Packet budget {coverage.publishPacketsPerSecond}/s, effective ceiling {coverage.effectiveMaxPacketsPerSecond}/s,
        configured ceiling {coverage.operatorMaxPacketsPerSecond}/s.
      </p>
      {coverage.capacityLimited && <p class="update-warning">Refresh may fall behind due to {limit}.</p>}
      <div class="view-grid">
        <Metric label="Sources awaiting first publication" value={String(coverage.firstSourceDue)} />
        <Metric label="Overdue sources" value={String(coverage.overdueSources)} />
        <Metric label="Longest source delay" value={formatDurationMs(coverage.maxSourceOverdueMillis)} />
        <Metric label="Files awaiting first keyword" value={String(coverage.firstKeywordDue)} />
        <Metric label="Overdue keyword files" value={String(coverage.overdueKeywords)} />
        <Metric label="Longest keyword delay" value={formatDurationMs(coverage.maxKeywordOverdueMillis)} />
      </div>
      <p class="hint">
        Distinct files in the current five-hour window ({formatDurationMs(coverage.windowSeconds * 1000)} elapsed).
        {coverage.countsTruncated && " Counts marked ≥ are lower bounds."}
        {" "}A store acknowledgement alone cannot verify that another client can find a file.
      </p>
      <div class="view-grid">
        <Metric label="Source attempts" value={count(coverage.attemptedFiles)} />
        <Metric label="Source acknowledgements" value={count(coverage.acknowledgedFiles)} />
        <Metric label="Source slots" value={String(coverage.sourceSlots)} />
        <Metric label="Keyword attempts" value={count(coverage.attemptedKeywordFiles)} />
        <Metric label="Keyword acknowledgements" value={count(coverage.acknowledgedKeywordFiles)} />
        <Metric label="Keyword slots" value={String(coverage.keywordSlots)} />
      </div>
      <p class="hint">
        Since network start, {coverage.lookupDatagrams} lookup packets, {coverage.storeDatagrams} store packets
        and {coverage.destinationDeferrals} destination deferrals.
      </p>
    </section>
  );
}

function SubsystemHealth({ diagnostics }: { diagnostics: RuntimeDiagnostics }) {
  const owner = diagnostics.persistence;
  if (!owner) return null;
  const blocked = (value?: boolean) => value == null ? "Unavailable" : value ? "Blocked" : "Allowed";
  const waiting = diagnostics.downloadsWaitingForStorage;
  return (
    <section class="panel card" aria-labelledby="subsystem-heading">
      <div class="section-title"><h2 id="subsystem-heading">Subsystem health</h2></div>
      <div class="view-grid">
        <Metric label="Outbound peer traffic" value={blocked(diagnostics.p2pEgressBlocked)} />
        <Metric label="Diagnostic output" value={blocked(diagnostics.diagnosticOutputBlocked)} />
        <Metric label="Waiting for storage" value={waiting == null ? "Unavailable" : String(waiting)} />
        <Metric label="Database worker" value={owner.faulted ? "Faulted" : owner.available ? "Running" : "Not started"} />
        <Metric label="Busy rejections" value={String(owner.busy)} />
      </div>
      <p class="hint">The storage count covers up to 256 downloads observed in the last 30 seconds.</p>
      {owner.faulted && <p class="update-warning">The database worker failed. Check the daemon log before retrying changes.</p>}
      {owner.available && <details>
        <summary>Database work by class</summary>
        <p class="hint">
          Stages taking at least {owner.slowThresholdMs} ms count as slow. One request can increment several counters.
          Counts reset when the database worker starts.
        </p>
        {(["operator", "bulk", "background"] as const).map((category) => {
          const counters = owner[category];
          return (
            <p key={category}>
              <strong>{{ operator: "Operator", bulk: "Bulk", background: "Background" }[category]}</strong>
              {" "}· Admitted {counters.admitted} · Slow admissions {counters.slowAdmission}
              {" "}· Slow queue waits {counters.slowQueue} · Slow operations {counters.slowService}
              {" "}· Slow result deliveries {counters.slowPublication}
            </p>
          );
        })}
      </details>}
    </section>
  );
}

export function DiagnosticsView(props: {
  app: unknown;
  capabilities: unknown;
  runtimeDiagnostics: RuntimeDiagnostics | null;
  eventStreamStatus: EventStreamStatus;
  focusStorage?: boolean;
  client: RestClient;
  run: RunFunction;
}) {
  const [downloadName, setDownloadName] = useState("");
  const diagnostics = props.runtimeDiagnostics ?? {};
  const resources = diagnostics.processResources;
  const eventStream = props.eventStreamStatus;
  const downloadEvents = diagnostics.downloadEvents ?? {};
  const reload = diagnostics.sharedDirectoryReloadProgress ?? {};
  const ed2kPublishPhase = stringField(recordField(diagnostics, "ed2kPublish"), "phase") || "unknown";
  const kadPublishPhase = stringField(recordField(diagnostics, "kadPublish"), "phase") || "unknown";
  const eventStreamMode = eventStream.mode === "streaming"
    ? "Streaming"
    : eventStream.mode === "reconnecting"
      ? "Reconnecting"
      : eventStream.mode === "connecting"
        ? "Connecting"
        : "Polling";

  const downloadJson = (value: unknown, fileName: string) => {
    const blob = new Blob([`${JSON.stringify(value, null, 2)}\n`], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    try {
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = fileName;
      anchor.click();
      setDownloadName(fileName);
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  const downloadSupport = async () => {
    const report = await props.client.supportReport();
    downloadJson(report, `emulebb-rust-support-report-${report.capturedAt}.json`);
  };

  const captureBundle = async () => {
    const bundle = await props.client.captureDiagnosticBundle(16 * 1024 * 1024);
    downloadJson(bundle, `emulebb-rust-diagnostic-bundle-${bundle.capturedAt}.json`);
  };

  return (
    <section class="view-stack">
      <section class="panel card">
        <div class="section-title">
          <h2>Diagnostics</h2>
        </div>
        <p class="hint">
          The limited support report includes build details, log counts, event times, severity,
          components, categories and OS error summaries. It can include slow delivery timings and
          deferred cleanup counts. It excludes credentials, settings, paths, content and peer
          identifiers, and raw log messages. Review the file before sharing. Nothing is sent automatically.
        </p>
        <div class="row-actions">
          <button class="btn" type="button" onClick={() => void props.run(downloadSupport, "Support report downloaded")}>
            <FileText size={15} />
            Download support report
          </button>
        </div>
        <p class="hint">
          For private troubleshooting only. The full bundle includes the API key, local paths,
          content and peer identifiers and raw logs. Keep it private.
        </p>
        <div class="row-actions">
          <button class="btn" type="button" onClick={() => {
            if (window.confirm(
              "Download a private diagnostic bundle? It includes the API key, local paths, content and peer identifiers, and raw logs and diagnostic data. Keep this file private."
            )) {
              void props.run(captureBundle, "Diagnostic bundle downloaded");
            }
          }}>
            <FileText size={15} />
            Capture private bundle
          </button>
        </div>
        {downloadName && <p class="hint">Downloaded: {downloadName}</p>}
        <div class="form-row danger-row">
          <button class="btn"
            type="button"
            onClick={() => void props.run(() => props.client.post("diagnostics/crash-tests", { confirmCrash: true }), "Crash test triggered")}
          >
            <Ban size={15} />
            Crash test
          </button>
          <button class="btn"
            type="button"
            onClick={() => void props.run(() => props.client.post("app/shutdown", { confirmShutdown: true }), "Shutdown requested")}
          >
            <Plug size={15} />
            Shutdown
          </button>
        </div>
      </section>
      <section class="panel card">
        <div class="section-title"><h2>Daemon resources</h2></div>
        <div class="view-grid">
          <Metric label="Resident memory" value={resources?.residentMemoryBytes == null ? "n/a" : formatBytes(resources.residentMemoryBytes)} />
          <Metric label="CPU usage" value={resources?.cpuUsagePercent == null ? "n/a" : `${resources.cpuUsagePercent.toFixed(1)}%`} />
        </div>
        <p class="hint">Memory is the daemon's resident RAM. CPU: 100% means one fully occupied core; multiple cores can exceed 100%.</p>
        <p class="hint">
          {resources?.sampledAt == null
            ? "Resource metrics are unavailable."
            : `Sampled ${new Date(resources.sampledAt * 1000).toLocaleTimeString()}. ${resources.cpuSampleIntervalMs == null
              ? "CPU usage needs two samples at least one second apart; unavailable counters show n/a."
              : `CPU average over ${(resources.cpuSampleIntervalMs / 1000).toFixed(1)} s.`}`}
        </p>
      </section>
      {diagnostics.kadPublish?.coverage && <KadPublication coverage={diagnostics.kadPublish.coverage} />}
      <SubsystemHealth diagnostics={diagnostics} />
      <DiagnosticsStorage client={props.client} focused={props.focusStorage} />
      <section class="view-grid">
        <Metric label="Process" value={String(diagnostics.processId ?? "n/a")} />
        <Metric label="Known Files" value={String(diagnostics.knownFileCount ?? 0)} />
        <Metric label="Shared Files" value={String(diagnostics.sharedFileCount ?? 0)} />
        <Metric label="Hashing" value={String(diagnostics.sharedHashingCount ?? 0)} />
        <Metric label="Reload" value={reload.phase ?? "idle"} />
        <Metric label="Hashed" value={`${reload.hashedCount ?? 0}/${reload.plannedHashCount ?? 0}`} />
        <Metric label="Read Rate" value={formatRate(reload.readRateBytesPerSec)} />
        <Metric label="Downloads" value={String(diagnostics.downloadFileCount ?? 0)} />
        <Metric label="Active Uploads" value={String(diagnostics.activeUploads ?? 0)} />
        <Metric label="Waiting Uploads" value={String(diagnostics.waitingUploads ?? 0)} />
        <Metric label="eD2K Publish" value={ed2kPublishPhase} />
        <Metric label="Kad Publish" value={kadPublishPhase} />
        <Metric label="Event Stream" value={eventStreamMode} />
        <Metric label="Last Event" value={eventStream.lastEventType ?? "n/a"} />
        <Metric label="Last Event ID" value={eventStream.lastEventId ?? "n/a"} />
        <Metric label="Reconnects" value={String(eventStream.reconnectAttempts)} />
        <Metric label="Poll Interval" value={`${eventStream.pollIntervalMs} ms`} />
        <Metric label="Stream Error" value={eventStream.lastError ?? "n/a"} />
        <Metric label="SSE Subscribers" value={String(downloadEvents.subscriberCount ?? 0)} />
        <Metric label="Event Queue" value={`${downloadEvents.queuedEventCount ?? 0}/${downloadEvents.channelCapacity ?? 0}`} />
        <Metric label="Latest Bus Event" value={String(downloadEvents.latestEventId ?? 0)} />
        <Metric label="Resume" value={downloadEvents.resumeBehavior ?? "n/a"} />
      </section>
      <section class="panel card">
        <div class="section-title">
          <h2>Runtime</h2>
        </div>
        <JsonPanel value={props.runtimeDiagnostics} />
      </section>
      <section class="panel card split">
        <div>
          <h2>App</h2>
          <JsonPanel value={props.app} />
        </div>
        <div>
          <h2>Capabilities</h2>
          <JsonPanel value={props.capabilities} />
        </div>
      </section>
    </section>
  );
}

export function LogsView(props: { logs: LogRecord[]; client: RestClient; run: RunFunction }) {
  return (
    <section class="panel card">
      <div class="section-title">
        <h2>Logs</h2>
        <button class="btn" type="button" onClick={() => void props.run(() => props.client.post("logs/operations/clear", { confirmClearLogs: true }), "Logs cleared")}>
          <Trash2 size={15} />
          Clear
        </button>
      </div>
      <TableScroll label="Logs">
        <table class="table table-vcenter card-table logs-table">
          <thead><tr><th>Time</th><th>Level</th><th>Message</th></tr></thead>
          <tbody>{props.logs.map((log, index) => <tr key={`${log.timestamp ?? index}-${index}`}>
            <td><time>{shortTime(log.timestamp)}</time></td>
            <td>{log.level ?? "INFO"}</td>
            <td class="text-break">{log.message ?? ""}</td>
          </tr>)}{props.logs.length === 0 && <EmptyRow colSpan={3} text="No log entries." />}</tbody>
        </table>
      </TableScroll>
    </section>
  );
}

export function SourceCountPair({ counts }: { counts?: SourceCounts | null }) {
  if (!counts) return <><span aria-hidden="true">—</span><span class="visually-hidden">Unknown source counts</span></>;
  return <>
    <span aria-hidden="true">{counts.completeSources} / {counts.partialSources}</span>
    <span class="visually-hidden">{counts.completeSources} seeds, {counts.partialSources} peers</span>
  </>;
}

function DownloadWaitFacts({ wait }: { wait: NonNullable<DownloadDetail["waitingDetail"]> }) {
  const causes = {
    "network-unavailable": "Peer networking is unavailable.",
    "awaiting-sources": "No available peer has confirmed a needed part.",
    "storage-unavailable": "Download storage or free space is unavailable.",
    "scheduler-capacity": "Ready to run when a download slot is free.",
  };
  return <>
    <div><dt>Wait reason</dt><dd>{causes[wait.code]}</dd></div>
    {wait.nextEligibleAt !== null && <div><dt>Earliest retry</dt><dd>{transferDate(wait.nextEligibleAt)}</dd></div>}
  </>;
}

export function DownloadStateLabel({ download }: { download: DownloadSummary }) {
  const labels = { network: "Waiting for network", sources: "Waiting for useful sources", resources: "Waiting for resources" };
  return <span><StatusPill value={download.state} />{download.state === "queued" && <small class="text-muted"> {labels[download.waitingReason]}</small>}</span>;
}

function CompactTransferList(props: { transfers: DownloadSummary[] }) {
  if (props.transfers.length === 0) {
    return <p class="empty">No downloads.</p>;
  }
  return (
    <TableScroll label="Recent downloads">
      <table class="table table-vcenter card-table">
        <thead><tr><th>Name</th><th>State</th><th>Progress</th></tr></thead>
        <tbody>{props.transfers.map((transfer) => <tr key={transfer.id}>
          <td>{transfer.name ?? transfer.hash}</td>
          <td><DownloadStateLabel download={transfer} /></td>
          <td>{formatProgress(transfer)}</td>
        </tr>)}</tbody>
      </table>
    </TableScroll>
  );
}
