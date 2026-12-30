import type { SettingsPatch, SettingsSnapshot } from "./settingsModel";
export type { SettingsValue, SettingsValues, SavedSetting, SavedSettings, SettingsReadData, SettingsSnapshot, SettingsPatch, SettingRule, SettingField, BootstrapSettingSpec, SettingsSectionResourceSpec, SettingsSurface } from "./settingsModel";

export type ApiEnvelope<T> = {
  data: T;
  meta?: Record<string, unknown>;
};

export type ApiError = {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
  };
};

type Recovery = "committed" | "uncertain" | "batch" | { retryAfterSeconds: number };

function recoveryFor(method: string, path: string, response: Response, error?: ApiError["error"]): Recovery | undefined {
  if (response.status !== 503) return;
  const storageRead = method === "GET" && path === "storage" && error?.code === "PERSISTENCE_BUSY";
  const captureRefusal = error?.code === "SERVICE_BUSY" && (
    (method === "POST" && path === "diagnostics/bundles") ||
    (method === "GET" && path === "diagnostics/support-report")
  );
  if (storageRead || captureRefusal) {
    const delay = response.headers.get("Retry-After");
    if (delay && /^[1-9][0-9]?$/.test(delay) && Number(delay) <= 60) return { retryAfterSeconds: Number(delay) };
    return;
  }
  if (method === "GET") return;
  if (error?.code === "PERSISTENCE_COMMITTED" && isRecord(error.details) && error.details.committed === true) return "committed";
  if (error?.code === "PERSISTENCE_UNAVAILABLE" || error?.code === "PERSISTENCE_BUSY" || error?.code === "PERSISTENCE_COMMITTED") return "uncertain";
}

function recoveryMessage(message: string, recovery?: Recovery): string {
  switch (recovery) {
    case undefined: return message;
    case "committed": return `${message} The change was saved. Check its current state before taking further action.`;
    case "uncertain": return `${message} The change may have been saved. Check its current state before trying again.`;
    case "batch": return `${message} Check each affected item. Retry only outstanding changes.`;
    default: return `${message} Try again in ${recovery.retryAfterSeconds} ${recovery.retryAfterSeconds === 1 ? "second" : "seconds"}.`;
  }
}

export class RestError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
    public readonly details?: unknown,
    public readonly recovery?: Recovery
  ) {
    super(recoveryMessage(message, recovery));
    this.name = "RestError";
  }
}

export const CURSOR_EXPIRED = "CURSOR_EXPIRED";

export type Page<T> = {
  items: T[];
  total?: number;
  offset?: number;
  limit?: number;
  nextCursor?: string | null;
  nextAfterHash?: string | null;
};

export type AppInfo = {
  build?: string;
  platform?: string;
  channel?: string;
  sourceRevision?: string;
  appName?: string;
  apiVersion?: string;
  contractVersion?: string;
  name?: string;
  version?: string;
  [key: string]: unknown;
};

export type DownloadResources = {
  active: number;
  preparing: number;
  waiting: number;
  concurrency: {
    mode: "automatic" | "fixed";
    configuredLimit: number | null;
    target: number;
    burstActive: number;
  };
  residentMemory: { usedBytes: number; softTargetBytes: number; limitBytes: number };
};

export type Stats = {
  downloadSpeedKiBps: number;
  uploadSpeedKiBps: number;
  downloadResources: DownloadResources;
  activeUploads?: number;
  waitingUploads?: number;
  totalTransfers?: number;
  sharedFiles?: number;
  sharedBytes?: number;
  [key: string]: unknown;
};

export type Status = {
  lifecycle?: { state?: string; [key: string]: unknown };
  servers?: ServerStatus;
  stats?: Stats;
  runtimeDiagnostics?: RuntimeDiagnostics;
  [key: string]: unknown;
};

export type Ed2kIdState = "unknown" | "low" | "high";

export type ServerStatus = {
  connected?: boolean;
  connecting?: boolean;
  currentServer?: ServerItem | null;
  ed2kIdState?: Ed2kIdState;
  serverCount?: number;
  [key: string]: unknown;
};

export type StorageRole = {
  kind: "profile" | "temp" | "incoming" | "shared" | "categoryTemp" | "categoryIncoming" | "webUi" | "diagnostics";
  name?: string;
};

export type StorageLocation = {
  path: string | null;
  displayPath: string;
  roles: StorageRole[];
  totalBytes: number | null;
  availableBytes: number | null;
};

export type StorageStatus = { locations: StorageLocation[] };

export type KadPublishCoverage = {
  eligibleFiles: number;
  firstSourceDue: number;
  firstKeywordDue: number;
  overdueSources: number;
  overdueKeywords: number;
  maxSourceOverdueMillis: number;
  maxKeywordOverdueMillis: number;
  attemptedFiles: number;
  acknowledgedFiles: number;
  attemptedKeywordFiles: number;
  acknowledgedKeywordFiles: number;
  sourceSlots: number;
  keywordSlots: number;
  publishPacketsPerSecond: number;
  operatorMaxPacketsPerSecond: number;
  effectiveMaxPacketsPerSecond: number;
  capacityLimited: boolean;
  limitingFactor: "none" | "host" | "operator" | "upload" | "contacts" | "destinationWindow" | "slots" | "pressure";
  indexComplete: boolean;
  countsTruncated: boolean;
  windowSeconds: number;
  lookupDatagrams: number;
  storeDatagrams: number;
  destinationDeferrals: number;
};

type PersistenceCounters = {
  admitted: number;
  slowAdmission: number;
  slowQueue: number;
  slowService: number;
  slowPublication: number;
};

export type RuntimeDiagnostics = {
  p2pEgressBlocked?: boolean;
  downloadsWaitingForStorage?: number;
  diagnosticOutputBlocked?: boolean;
  persistence?: {
    available: boolean;
    faulted: boolean;
    busy: number;
    slowThresholdMs: number;
    operator: PersistenceCounters;
    bulk: PersistenceCounters;
    background: PersistenceCounters;
  };
  processId?: number;
  processResources?: ProcessResources;
  knownFileCount?: number;
  sharedFileCount?: number;
  sharedHashingCount?: number;
  sharedDirectoryReloadProgress?: SharedDirectoryReloadProgress;
  ed2kPublish?: Record<string, unknown>;
  kadPublish?: Record<string, unknown> & { coverage?: KadPublishCoverage };
  downloadEvents?: DownloadEventRuntimeDiagnostics;
  downloadFileCount?: number;
  activeUploads?: number;
  waitingUploads?: number;
  geolocation?: Record<string, unknown> | null;
  [key: string]: unknown;
};

export type ProcessResources = {
  sampledAt: number | null;
  residentMemoryBytes: number | null;
  cpuUsagePercent: number | null;
  cpuSampleIntervalMs: number | null;
};

export type DownloadEventRuntimeDiagnostics = {
  enabled?: boolean;
  stream?: string;
  epoch?: string;
  channelCapacity?: number;
  queuedEventCount?: number;
  subscriberCount?: number;
  latestEventId?: number;
  nextEventId?: number;
  resumeBehavior?: string;
  [key: string]: unknown;
};

export type DownloadWaitingReason = "network" | "sources" | "resources";
export type DownloadState = "queued" | "waiting-metadata" | "downloading" | "stopping" | "stopped" | "verifying" | "delivering" | "completed" | "removing" | "failed";
export type SourceCounts = { completeSources: number; partialSources: number };

export type DownloadSummary = {
  id: string;
  hash: string;
  name: string;
  sizeBytes: number | null;
  progress: number | null;
  downloadRateBytesPerSecond: number;
  observedSourceCounts: SourceCounts | null;
  intent: "started" | "stopped";
  category: string | null;
  createdAt: number;
  updatedAt: number;
  completedAt: number | null;
} & ({ state: "queued"; waitingReason: DownloadWaitingReason }
  | { state: Exclude<DownloadState, "queued">; waitingReason: null });

export type DownloadDetail = DownloadSummary & {
  nameEditable?: boolean;
  sanitizedName?: string;
  waitingDetail: {
    code: "network-unavailable" | "awaiting-sources" | "storage-unavailable" | "scheduler-capacity";
    nextEligibleAt: number | null;
  } | null;
  deliveryRetry: { mode: "automatic" } | { mode: "manual"; generation: string } | null;
  payloadVerified: boolean;
  delivery: { path: string | null; displayPath: string | null; state: "pending" | "delivered"; ownership: "none" | "owned" | "unowned" };
  failure: { code: string; message: string; failedAt: number } | null;
};

export type CursorPage<T> = {
  data: T[];
  meta: { apiVersion: string; nextCursor: string | null; hasMore: boolean; total?: number };
};

export type LibraryTag = { name: string };

export type DownloadVerification =
  | "full" | "partial" | "partial-damaged" | "damaged" | "conflict"
  | "no-verified-parts" | "no-storage" | "already-running" | "superseded";

export type DownloadBatchItem = {
  verification?: DownloadVerification;
  id: string;
  status: "accepted" | "unchanged" | "failed";
  httpStatus: number;
  error?: { code: string; message: string; details: unknown };
};

export type HashBatchItem = Omit<DownloadBatchItem, "id" | "verification"> & { hash: string };

export type DownloadEvent = {
  id: number;
  epoch: string;
} & (
  | { type: "download.changed" | "download.removed"; downloadId: string }
  | { type: "sync.reset"; reason: "initial" | "reconnect" | "lagged" | "epoch-changed" | "bulk-change"; missed?: number }
);

export type DownloadDiscoverySource = "serverTcp" | "serverUdp" | "kad" | "sourceExchange" | "searchResult" | "fileLink";
export type DownloadConnectionRoute = "idle" | "unknown" | "directTcp" | "serverCallback" | "kadBuddyCallback" | "directUdpCallback";

export type DownloadSource = {
  discoverySource: DownloadDiscoverySource | null;
  connectionRoute: DownloadConnectionRoute;
  id: string;
  userName?: string;
  userHash?: string | null;
  downloadState?: string;
  address?: string;
  port?: number;
  downloadRateBytesPerSecond?: number;
  requestedFileName?: string | null;
  clientSoftware?: string;
  reportedFileNames?: Array<{
    rawName: string;
    normalizedName: string;
    origin: string;
    reporterEndpoint: string | null;
    observedAt: number;
  }>;
  reportedFileNamesHasMore?: boolean;
  viewSharedFiles?: boolean;
  sharedFilesRequestPending?: boolean;
  banned?: boolean;
  friend?: boolean;
  lowId?: boolean;
  [key: string]: unknown;
};

export type PeerBrowseStart = {
  ok: true;
  alreadyPending: boolean;
  browseId: string;
};

export type PeerBrowsePage = {
  browseId: string;
  status: "pending" | "complete" | "denied" | "timeout" | "disconnected" | "malformed" | "limit";
  total: number;
  offset: number;
  files: Array<{
    directory: string | null;
    fileHash: string;
    displayName: string;
    sizeBytes: number;
    peerMetadata?: Partial<SearchResultMedia> & { rating?: number };
  }>;
};

export type SearchResultMedia = {
  artist: string;
  album: string;
  title: string;
  lengthSeconds: number;
  bitrateKbps: number;
  codec: string;
};

export type SearchLocalEvidence = {
  inLibrary: boolean;
  onDisk: boolean;
  shared: boolean;
  downloadId: string | null;
  lastCompletedAt: number | null;
  lastCancellation: { downloadId: string; cancelledAt: number } | null;
};

export type SearchSizeBytes = string;

export type SearchResult = {
  id: string;
  searchId?: string;
  hash: string;
  displayName: string;
  sizeBytes: SearchSizeBytes | null;
  sources?: number;
  completeSources?: number;
  reportedSourceCounts: SourceCounts | null;
  nameWarning?: {
    reason: "conflicting-titles";
    distinctTitles: number;
    reportingNetworks: number;
    observationsReviewed: number;
    truncated: boolean;
  } | null;
  fileType?: string;
  media?: SearchResultMedia;
  extension?: string;
  directory?: string;
  rating: number | null;
  aichHash?: string | null;
  complete?: boolean;
  local: SearchLocalEvidence;
};

export type SearchObservation = {
  id: string;
  origin: "server" | "global" | "kad";
  reporterEndpoint: string | null;
  publisherId: string | null;
  comment: string | null;
  rawName: string | null;
  normalizedName: string | null;
  sizeBytes: SearchSizeBytes | null;
  sources: number | null;
  completeSources: number | null;
  sourceClientId: number | null;
  sourceClientPort: number | null;
  fileType: string | null;
  media: { artist: string | null; album: string | null; title: string | null;
    lengthSeconds: number | null; bitrateKbps: number | null; codec: string | null };
  rating: number | null;
  aichHash: string | null;
  complete: boolean | null;
  directory: string | null;
  firstSeenAt: number;
  lastSeenAt: number;
  observationCount: number;
};

export type SearchCriteria = {
  extension?: string;
  minSizeBytes?: SearchSizeBytes | null;
  maxSizeBytes?: SearchSizeBytes | null;
  minAvailability?: number | null;
  minCompleteSources?: number | null;
  minBitrateKbps?: number | null;
  minLengthSeconds?: number | null;
  codec?: string;
  title?: string;
  album?: string;
  artist?: string;
};

export type SearchProgress = {
  /** Observations, including repeats. One result can have several aliases. */
  observedCandidates?: number;
  locallyFilteredCandidates?: number;
  phase: string;
  completedUnits: number;
  totalUnits?: number | null;
  unit: string;
};

export type SearchItem = {
  id: string;
  parentSearchId?: string | null;
  query?: string;
  status?: "queued" | "running" | "completed" | "error" | "stopped";
  /** A completed session can still have incomplete connected-server coverage. */
  statusReason?: string | null;
  requestedMethod?: string;
  resolvedMethod?: string | null;
  type?: string;
  criteria?: SearchCriteria;
  progress?: SearchProgress | null;
  resultCount: number;
  createdAt?: number;
  updatedAt?: number;
  completedAt?: number | null;
};

export type ServerItem = {
  endpoint?: string;
  id?: string;
  address?: string;
  port?: number;
  name?: string;
  priority?: string;
  connected?: boolean;
  connecting?: boolean;
  enabled?: boolean;
  static?: boolean;
  users?: number;
  files?: number;
  current?: boolean;
  description?: string;
  dynIp?: string;
  auxiliaryPorts?: number[];
  failedCount?: number;
  hardFiles?: number;
  ip?: string;
  ping?: number;
  softFiles?: number;
  offerFilesMode?: string;
  offerFilesBatchMax?: number;
  offerFilesMinIntervalMs?: number;
  offerFilesFallbackReason?: string;
  offerFilesPublishedEntries?: number;
  offerFilesPendingEntries?: number;
  version?: string;
  obfuscationTcpPort?: number | null;
  udpFlags?: number | null;
  hostName?: string | null;
  hostNameStatus?: string | null;
  hostNameResolvedAt?: number | null;
  hostNameError?: string | null;
  [key: string]: unknown;
};

export type KadNode = {
  nodeId?: string;
  ip?: string;
  hostName?: string | null;
  hostNameStatus?: string | null;
  hostNameResolvedAt?: number | null;
  hostNameError?: string | null;
  udpPort?: number;
  tcpPort?: number;
  kadVersion?: number;
  verified?: boolean;
  contactType?: string;
  probeType?: number;
  udpKeyKnown?: boolean;
  helloSourceUdpPort?: number | null;
  udpFirewalled?: boolean;
  tcpFirewalled?: boolean;
  receivedHelloPacket?: boolean;
  bootstrap?: boolean;
  createdAt?: number;
  lastSeen?: number;
  [key: string]: unknown;
};

export type KadStatus = {
  running?: boolean;
  connected?: boolean;
  firewallState?: KadFirewallVerdict;
  bootstrapping?: boolean;
  bootstrapProgress?: number | null;
  contactCount?: number | null;
  lanMode?: boolean;
  users?: number | null;
  files?: number | null;
  nodes?: number;
  indexedKeywords?: number;
  indexedSources?: number;
  blockedByVpnGuard?: boolean;
  operationQueued?: boolean;
  alreadyRunning?: boolean;
  network?: NetworkStatus;
};

export type LogRecord = {
  timestamp?: number;
  level?: string;
  message?: string;
  target?: string;
  [key: string]: unknown;
};

export type Category = {
  name: string;
  tempDir: string | null;
  destinationDir: string | null;
  comment: string;
};

export type SupportReport = {
  schema: "emulebb.support-diagnostics/2";
  capturedAt: number;
  build: { version: string; channel: string; sourceRevision: string };
  included: string;
  excluded: string[];
  limits: { maxReadBytes: number; maxSegments: number; maxRecords: number };
  snapshot: {
    bytesRead: number; segmentsRead: number; truncated: boolean;
    malformedRecordsOmitted: number; readIssues: number;
  };
  recentLogs: {
    timestamp: number; level: string; component: string; eventCode: string;
    errorPresent: boolean; osError: { code: number; kind: string } | null;
    timing?: { dispatchMs: number; elapsedMs: number }; deferredJobs?: number;
  }[];
};

export type DiagnosticBundle = Record<string, unknown> & {
  schema: "emulebb.diagnostic-bundle.v8";
  capturedAt: number;
};

export type Friend = {
  userHash?: string;
  name?: string;
  lastSeen?: number | null;
  address?: string | null;
  port?: number;
  [key: string]: unknown;
};

export type UploadScoreBreakdown = {
  score: number;
  creditRatio: number;
  filePriorityScore: number;
  lowRatioApplied: boolean;
  lowRatioBonus: number;
  lowIdPenaltyApplied: boolean;
  lowIdDivisor: number;
  oldClientPenaltyApplied: boolean;
};

export type ClientBan = {
  id: string;
  scope: "peer" | "ipv4";
  target: string;
  origin: "automatic" | "upload" | "uploadQueue" | "downloadSource";
  expiresInSeconds: number;
};

export type Upload = {
  id: string;
  userHash: string | null;
  clientSoftware: string | null;
  uploadState: "queued" | "connecting" | "uploading";
  uploadRateBytesPerSec: number;
  sessionUploadedBytes: number;
  waitTimeSeconds: number;
  uploadDurationSeconds: number | null;
  address: string;
  port: number;
  lowId: boolean | null;
  friendSlot: boolean;
  connected: boolean;
  requestedFileHash: string;
  requestedFileName: string | null;
  requestedFileSizeBytes: number | null;
  filePartsAvailable: number | null;
  filePartsTotal: number | null;
  queueRank: number | null;
  scoreBreakdown?: UploadScoreBreakdown;
};

export type LibraryLocation =
  | { path: string; present: boolean }
  | { path: null; displayPath: string; present: boolean };

export type LibraryFile = {
  hash: string; displayName: string; sizeBytes: number | null; present: boolean; sharingEnabled: boolean;
  sessionUploadedBytes: number; sessionUploadRequests: number; sessionAcceptedUploads: number;
  lifetimeUploadedBytes: number; lifetimeUploadRequests: number; lifetimeAcceptedUploads: number;
  lastUploadRequestedAt: number | null; lastUploadedAt: number | null;
};
export type LibraryFileDetail = LibraryFile & {
  uploadPriority: string; comment: string; rating: number;
  ed2kLink: string | null; publication: LibraryFilePublication;
};

export type LibraryFilePublishState =
  | "unavailable"
  | "waiting"
  | "queued"
  | "publishing"
  | "partial"
  | "published"
  | "failed";

export type LibraryFilePublishLane = {
  state: LibraryFilePublishState;
  lastSuccessAt: number | null;
};

export type LibraryFileKadKeywordPublish = LibraryFilePublishLane & {
  publishedKeywords: number;
  totalKeywords: number;
};

export type LibraryFilePublication = {
  ed2k: LibraryFilePublishLane;
  kadKeyword: LibraryFileKadKeywordPublish;
  kadSource: LibraryFilePublishLane;
};

export type LibraryRootWatchState = "disabled" | "starting" | "watching" | "degraded" | "reconciling";

export type LibraryRoot = {
  id: string;
  path: string;
  watchEnabled: boolean;
  watchState: LibraryRootWatchState;
  scanRequired: boolean;
  managed: boolean;
  shareable: boolean;
  accessible: boolean;
  lastScannedAt: number | null;
};

export type SharedDirectoryReloadProgress = {
  phase?: string;
  errorCode?: "SCAN_FAILED" | null;
  running?: boolean;
  pending?: boolean;
  scannedCount?: number;
  plannedHashCount?: number;
  activeHashCount?: number;
  hashedCount?: number;
  failedHashCount?: number;
  reusedCount?: number;
  newCount?: number;
  changedCount?: number;
  escapedDisplayPathCount?: number;
  missingFingerprintCount?: number;
  statFailedCount?: number;
  skippedFailedCount?: number;
  skippedIntakeCount?: number;
  prunedCount?: number;
  staleHashCount?: number;
  diskCount?: number;
  plannedHashBytes?: number;
  completedHashBytes?: number;
  plannedReadBytes?: number;
  completedReadBytes?: number;
  readRateBytesPerSec?: number;
  startedAt?: number | null;
  updatedAt?: number | null;
  active?: SharedDirectoryHashActiveFile[];
  recent?: SharedDirectoryHashRecentFile[];
  upcoming?: SharedDirectoryHashQueuedFile[];
  disks?: SharedDirectoryHashDiskProgress[];
  [key: string]: unknown;
};

export type SharedDirectoryHashActiveFile = {
  id?: string;
  diskKey?: string;
  path?: string;
  name?: string;
  sizeBytes?: number;
  reason?: string;
  stage?: string;
  stageReadBytes?: number;
  stageTotalBytes?: number;
  readBytes?: number;
  readBytesTotal?: number;
  readRateBytesPerSec?: number;
  startedAt?: number;
  updatedAt?: number;
  [key: string]: unknown;
};

export type SharedDirectoryHashRecentFile = {
  id?: string;
  diskKey?: string;
  path?: string;
  name?: string;
  sizeBytes?: number;
  reason?: string;
  result?: string;
  error?: string | null;
  hash?: string | null;
  readBytes?: number;
  readBytesTotal?: number;
  durationMs?: number;
  averageReadRateBytesPerSec?: number;
  finishedAt?: number;
  [key: string]: unknown;
};

export type SharedDirectoryHashQueuedFile = {
  id?: string;
  diskKey?: string;
  path?: string;
  name?: string;
  sizeBytes?: number;
  reason?: string;
  order?: number;
  [key: string]: unknown;
};

export type SharedDirectoryHashDiskProgress = {
  diskKey?: string;
  plannedCount?: number;
  activeCount?: number;
  completedCount?: number;
  failedCount?: number;
  queuedCount?: number;
  plannedReadBytes?: number;
  completedReadBytes?: number;
  readRateBytesPerSec?: number;
  currentPath?: string | null;
  currentName?: string | null;
  currentStage?: string | null;
  [key: string]: unknown;
};

export type LibraryScan = {
  hashingCount?: number;
  reloadProgress?: SharedDirectoryReloadProgress;
  [key: string]: unknown;
};

export type SharedFileIgnorePattern = {
  pattern: string;
  [key: string]: unknown;
};

export type SharedFileIgnoreRule = {
  key: string;
  matchKind: string;
  pattern: string;
  enabled: boolean;
  [key: string]: unknown;
};

export type SharedFileIgnores = {
  custom?: SharedFileIgnorePattern[];
  defaults?: SharedFileIgnoreRule[];
  [key: string]: unknown;
};

export type VpnGuardMode = "off" | "block";

export type VpnGuardProbeStatus = {
  attempted?: boolean;
  succeeded?: boolean;
  publicIp?: string | null;
  provider?: string;
  error?: string | null;
  [key: string]: unknown;
};

export type VpnGuardStatus = {
  enabled?: boolean;
  mode?: VpnGuardMode;
  allowedPublicIpCidrs?: string[];
  startupBlocked?: boolean;
  startupBlockReason?: string;
  publicIp?: string | null;
  egressVerified?: boolean;
  egressBlockReason?: string;
  stunProbe?: VpnGuardProbeStatus;
  httpProbe?: VpnGuardProbeStatus;
  [key: string]: unknown;
};

export type NetworkPorts = {
  tcp?: number;
  udp?: number;
  serverUdp?: number | null;
  [key: string]: unknown;
};

export type NetworkBinding = {
  configuredAddress?: string | null;
  configuredInterfaceId?: string | null;
  configuredInterfaceName?: string | null;
  activeConfiguredAddress?: string | null;
  activeInterfaceId?: string | null;
  activeInterfaceName?: string | null;
  activeInterfaceIndex?: number | null;
  resolveResult?: string;
  [key: string]: unknown;
};

export type NetworkReadiness =
  | "disabled" | "waiting_for_binding" | "blocked_by_vpn_guard"
  | "starting" | "stopped" | "ready";

export type NetworkEndpointDiagnostics = {
  role: "ed2k_peer_tcp" | "kad_udp";
  localAddress: string;
  advertisedPort: number;
  gatewayGrant: Pick<NatMapping, "backend" | "leaseKind" | "leaseExpiresInSecs"> & { externalAddress: string } | null;
  inbound: { status: "unknown" } | { status: "peer_verified"; externalAddress: string; observedAtUnixSecs: number };
};

type NetworkEgressObservation = {
  source: "ed2k_server" | "stun";
  publicIp: string;
  observedAtUnixSecs: number | null;
};

export type ForwardedPortDiagnostics = {
  source: "configured" | "gluetun" | "leaseFile";
  status: "configured" | "waiting" | "assigned" | "refresh_delayed" | "missing" | "expired"
    | "invalid" | "unauthorized" | "management_conflict" | "route_unavailable";
  port: number | null;
  lastConfirmedAtUnixSecs: number | null;
  lastChangedAtUnixSecs: number | null;
  bindConflict: boolean;
};

export type BuddyServingLimit = "disabled" | "operator" | "hardCeiling" | "connections" | "upload" | "uploadUnspecified";

export type BuddyServingStatus = {
  eligible: boolean;
  capacity: number;
  limitingFactor?: BuddyServingLimit;
  active: number;
  pending: number;
  available: number;
  oldestSecs: number;
  admitted: number;
  refused: number;
  expired: number;
  callbacks: number;
  reasks: number;
  written: number;
  forwardedBytes: number;
  dropped: number;
  limited: number;
  rendezvous: {
    received: number;
    queued: number;
    written: number;
    hints: number;
    punches: number;
    failures: number;
    incompatible: number;
    refused: number;
    unknown: number;
    limited: number;
    malformed: number;
    expired: number;
  };
};

export type KadFirewallVerdict = "unknown" | "open" | "firewalled";

export type NetworkDiagnostics = {
  readiness: NetworkReadiness;
  forwardedPort: ForwardedPortDiagnostics;
  buddyServing: BuddyServingStatus;
  kadRecovery?: {
    probeGradingPaused: boolean;
    heldContacts: number;
    agingPauses: number;
    probesWhilePaused: number;
    buddyCandidates: number;
    unansweredBuddyCandidates: number;
    buddyReasksAccepted: number;
    buddyReasksFull: number;
    buddyReasksClosed: number;
  };
  egress: { ed2kServer: NetworkEgressObservation | null; stun: NetworkEgressObservation | null };
  ed2kServerVerdict: "unknown" | "high_id" | "low_id";
  ed2kCallbackRefreshPending: boolean;
  kadTcpVerdict: KadFirewallVerdict;
  kadUdpVerdict: KadFirewallVerdict;
  endpoints: NetworkEndpointDiagnostics[];
};

export type NetworkStatus = {
  ports?: NetworkPorts;
  binding?: NetworkBinding;
  vpnGuard?: VpnGuardStatus;
  diagnostics: NetworkDiagnostics;
  [key: string]: unknown;
};

export type NatBackend = "pcp-natpmp" | "upnp";

export type NatMapping = {
  name: string;
  protocol: "tcp" | "udp";
  localAddr: string;
  externalAddr: string;
  backend: NatBackend;
} & (
  | { leaseKind: "finite"; leaseExpiresInSecs: number }
  | { leaseKind: "permanent" | "unknown"; leaseExpiresInSecs: null }
);

export type NatGateway = {
  backend?: NatBackend;
  controlUrl?: string;
  localIp?: string | null;
  gatewayIp?: string | null;
  externalIp?: string | null;
  [key: string]: unknown;
};

export type NatStatus = {
  enabled?: boolean;
  gatewayDiscovered?: boolean;
  backend?: NatBackend | null;
  protocol?: string | null;
  bindIp?: string | null;
  pcpServerIp?: string | null;
  igdIp?: string | null;
  minissdpdSocket?: string | null;
  ssdpLocalPort?: number | null;
  externalIpOverride?: string | null;
  gateway?: NatGateway | null;
  mappings?: NatMapping[];
  observedExternalAddresses?: string[];
  lastRefreshUnixSecs?: number | null;
  lastError?: string | null;
  [key: string]: unknown;
};

export type IpFilterStatus = {
  configured?: boolean;
  reloadable?: boolean;
  path?: string;
  level?: number;
  rangeCount?: number;
  [key: string]: unknown;
};

export type Snapshot = {
  app?: AppInfo;
  status?: Status;
  downloads?: { unfinished: number; completed: number };
  kad?: KadStatus;
  network?: NetworkStatus;
  logs?: LogRecord[];
  [key: string]: unknown;
};

export type DiscoveryImport = {
  ok: true;
  recordsRead: number;
  recordsAccepted: number;
  bootstrapOnly: boolean;
};

export type RestClientOptions = {
  basePath?: string;
  fetch?: typeof fetch;
};

export type StreamDownloadEventsOptions = {
  signal?: AbortSignal;
  lastEventId?: string;
};

export function encodeSegment(value: string): string {
  return encodeURIComponent(value);
}

export class RestClient {
  private apiKey = "";
  private onSessionLost: (() => void) | undefined;
  private readonly basePath: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: RestClientOptions = {}) {
    this.basePath = normalizeBasePath(options.basePath ?? "/api/v1");
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  setApiKey(apiKey: string, onSessionLost?: () => void): void {
    this.apiKey = apiKey.trim();
    this.onSessionLost = onSessionLost;
  }

  private async fetchForSession(url: string, options: RequestInit) {
    const owner = this.onSessionLost;
    const response = await this.fetchImpl(url, options);
    // A request from a retired session must not dismiss the next editor,
    // including when both sessions used the same key.
    if (response.status === 401 && owner && owner === this.onSessionLost && !options.signal?.aborted) {
      owner();
    }
    return response;
  }

  /** Preserve the opaque saved revision alongside coherent settings data. */
  async getSettings(signal?: AbortSignal): Promise<SettingsSnapshot> {
    return checkedSettingsSnapshot(await this.request<SettingsSnapshot>("GET", "settings", undefined, "json", signal));
  }

  /** Submit one CAS write without retry or revision conversion. */
  async patchSettings(patch: SettingsPatch, signal?: AbortSignal): Promise<SettingsSnapshot> {
    return checkedSettingsSnapshot(await this.request<SettingsSnapshot>("PATCH", "settings", patch, "json", signal));
  }

  async get<T>(path: string, signal?: AbortSignal): Promise<T> {
    return this.request<T>("GET", path, undefined, "envelope", signal);
  }

  /** Read the current bounded data array together with its opaque continuation. */
  async getPage<T>(path: string, signal?: AbortSignal): Promise<CursorPage<T>> {
    return this.request<CursorPage<T>>("GET", path, undefined, "json", signal);
  }

  async controlDownloads(action: "start" | "stop" | "verify", ids: string[]): Promise<DownloadBatchItem[]>;
  async controlDownloads(action: "remove", ids: string[], deleteData: boolean): Promise<DownloadBatchItem[]>;
  async controlDownloads(action: "start" | "stop" | "verify" | "remove", ids: string[], deleteData?: boolean): Promise<DownloadBatchItem[]> {
    const items = await this.post<DownloadBatchItem[]>(`downloads/${action}`,
      action === "remove" ? { ids, deleteData } : { ids });
    if (action === "verify" && (items.length !== ids.length || items.some((item, i) => item.id !== ids[i]))) {
      throw new Error("Verification reply did not match the requested downloads.");
    }
    return this.checkDownloadResults(items);
  }

  async retryDelivery(id: string, generation: string): Promise<DownloadBatchItem> {
    const items = await this.post<DownloadBatchItem[]>("downloads/start", { retryDelivery: { id, generation } });
    if (items.length !== 1 || items[0].id !== id) throw new Error("Unexpected delivery reply. Check the download status.");
    return this.checkDownloadResults(items)[0];
  }

  private checkDownloadResults(items: DownloadBatchItem[]): DownloadBatchItem[] {
    const failed = items.filter((item) => item.status === "failed");
    if (failed.length) {
      const first = failed[0];
      throw new RestError(failed.map((item) => `${item.id}: ${item.error?.message ?? "Operation failed"}`).join("; "),
        first.httpStatus, first.error?.code, items, "batch");
    }
    return items;
  }

  /** Apply an explicit hash selection and surface per-item failures from HTTP 207. */
  async controlLibraryTags(action: "add" | "remove", tag: string, hashes: string[]): Promise<HashBatchItem[]> {
    const items = await this.post<HashBatchItem[]>(`library/files/tags/${action}`, { tag, hashes });
    const failed = items.filter((item) => item.status === "failed");
    if (failed.length) {
      const first = failed[0];
      throw new RestError(failed.map((item) => `${item.hash}: ${item.error?.message ?? "Operation failed"}`).join("; "),
        first.httpStatus, first.error?.code, items, "batch");
    }
    return items;
  }

  async importDiscovery(name: "server.met" | "nodes.dat", document: Blob): Promise<DiscoveryImport> {
    if (!document.size || document.size > 8192) throw new Error("Choose a file between 1 and 8192 bytes.");
    const path = name === "server.met" ? "servers/operations/import-met-file" : "kad/operations/import-nodes-file";
    return this.request<DiscoveryImport>("POST", path, document);
  }

  async post<T>(path: string, body: unknown = {}, signal?: AbortSignal): Promise<T> {
    return this.request<T>("POST", path, body, "envelope", signal);
  }

  async postWithStatus<T>(path: string, body: unknown, signal?: AbortSignal): Promise<{ data: T; status: number }> {
    return this.requestWithStatus<T>("POST", path, body, "envelope", signal);
  }

  /** Accept only the limited projection. Never derive it from the private bundle. */
  async supportReport(): Promise<SupportReport> {
    const report = await this.get<SupportReport>("diagnostics/support-report");
    if (!isRecord(report) || report.schema !== "emulebb.support-diagnostics/2" ||
        !Number.isSafeInteger(report.capturedAt) || report.capturedAt < 0 ||
        !isRecord(report.build) || !isRecord(report.limits) || !isRecord(report.snapshot) ||
        !Array.isArray(report.excluded) || !Array.isArray(report.recentLogs) ||
        report.recentLogs.length > report.limits.maxRecords) {
      throw new Error("Support report returned an unexpected response");
    }
    return report;
  }

  async captureDiagnosticBundle(maxBytes: number): Promise<DiagnosticBundle> {
    // This endpoint deliberately returns the bundle itself, not a data envelope.
    const bundle = await this.request<Record<string, unknown>>(
      "POST", "diagnostics/bundles", { confirmCapture: true, maxBytes }, "json"
    );
    if (!isRecord(bundle) || bundle.schema !== "emulebb.diagnostic-bundle.v8" || typeof bundle.capturedAt !== "number" || !Number.isSafeInteger(bundle.capturedAt) || bundle.capturedAt < 0) {
      throw new Error("Diagnostic bundle returned an unexpected response");
    }
    return bundle as DiagnosticBundle;
  }

  async patch<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>("PATCH", path, body);
  }

  async delete<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("DELETE", path, body);
  }

  async streamDownloadEvents(
    onEvent: (event: DownloadEvent, cursor?: string) => void,
    options: StreamDownloadEventsOptions = {}
  ): Promise<void> {
    const headers: Record<string, string> = { Accept: "text/event-stream" };
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    if (options.lastEventId) {
      headers["Last-Event-ID"] = options.lastEventId;
    }
    const requestPath = `${this.basePath}/events`;
    const response = await this.fetchForSession(requestPath, {
      method: "GET",
      headers,
      signal: options.signal
    });
    if (!response.ok) {
      const text = await response.text();
      const value = parseApiEnvelope<unknown>("GET", requestPath, response, text);
      const message = value?.error?.message ?? `GET ${requestPath} failed`;
      throw new RestError(message, response.status, value?.error?.code, value?.error?.details);
    }
    if (!isEventStreamResponse(response)) {
      throw new Error(`GET ${requestPath} returned ${describeContentType(response)}; expected text/event-stream`);
    }
    if (!response.body) {
      throw new Error(`GET ${requestPath} returned no stream body`);
    }
    await readDownloadEventStream(response.body, onEvent, options.signal);
  }

  private async request<T>(method: string, path: string, body?: unknown, responseKind: "envelope" | "json" = "envelope", signal?: AbortSignal): Promise<T> {
    const response = await this.requestWithStatus<T>(method, path, body, responseKind, signal);
    return response.data;
  }

  private async requestWithStatus<T>(method: string, path: string, body: unknown, responseKind: "envelope" | "json", signal?: AbortSignal): Promise<{ data: T; status: number }> {
    const headers: Record<string, string> = {};
    if (this.apiKey) {
      headers["X-API-Key"] = this.apiKey;
    }
    const init: RequestInit = { method, headers };
    if (signal) init.signal = signal;
    if (body instanceof Blob) {
      headers["Content-Type"] = "application/octet-stream";
      init.body = body;
    } else if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const response = await this.fetchForSession(`${this.basePath}/${path}`, init);
    const text = await response.text();
    const requestPath = `${this.basePath}/${path}`;
    const value = parseApiEnvelope<T>(method, requestPath, response, text);
    if (!response.ok) {
      const message = value?.error?.message ?? `${method} ${requestPath} failed`;
      throw new RestError(message, response.status, value?.error?.code, value?.error?.details,
        recoveryFor(method, path, response, value?.error));
    }
    return { data: (responseKind === "json" ? value : value?.data) as T, status: response.status };
  }
}

function checkedSettingsSnapshot(value: SettingsSnapshot): SettingsSnapshot {
  const revision = value?.meta?.settingsRevision;
  if (typeof revision !== "string" || !/^[1-9][0-9]{0,18}$/.test(revision) || BigInt(revision) > 9223372036854775807n
      || !isRecord(value.data?.saved) || !isRecord(value.data?.effective)
      || !Array.isArray(value.data?.application?.pendingRestart) || !Array.isArray(value.data?.application?.failed)) {
    throw new Error("Settings response is missing a valid saved revision or settings data.");
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function normalizeBasePath(basePath: string): string {
  return basePath.replace(/\/+$/, "");
}

const DOWNLOAD_EVENT_FRAME_BYTES = 65_536;
const SSE_LF = 10;
const SSE_CR = 13;

async function readDownloadEventStream(
  body: ReadableStream<Uint8Array>,
  onEvent: (event: DownloadEvent, cursor?: string) => void,
  signal?: AbortSignal
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  // Frame storage includes at most four bytes of an incomplete delimiter.
  // Delimiting bytes first keeps a malformed frame from discarding earlier
  // valid events delivered in the same read.
  const frame = new Uint8Array(DOWNLOAD_EVENT_FRAME_BYTES + 4);
  let length = 0;
  let cancelled = false;
  const cancelReader = () => {
    if (!cancelled) {
      cancelled = true;
      void reader.cancel().catch(() => undefined);
    }
  };
  signal?.addEventListener("abort", cancelReader, { once: true });
  try {
    while (!signal?.aborted) {
      const { done, value } = await reader.read();
      if (signal?.aborted) return;
      if (done) {
        if (length !== 0) throw new Error("Download event stream ended with an incomplete frame");
        return;
      }
      for (const byte of value) {
        frame[length++] = byte;
        const separator = sseSeparatorLength(frame, length);
        if (separator !== 0) {
          const payloadLength = length - separator;
          if (payloadLength > DOWNLOAD_EVENT_FRAME_BYTES) {
            throw new Error("Download event frame exceeds the stream buffer limit");
          }
          let decoded: string;
          try {
            decoded = decoder.decode(frame.subarray(0, payloadLength));
          } catch {
            throw new Error("Download event frame contains invalid UTF-8");
          }
          const event = parseDownloadEventFrame(decoded);
          length = 0;
          if (event) onEvent(event.event, event.cursor);
          if (signal?.aborted) return;
        } else if (
          length > DOWNLOAD_EVENT_FRAME_BYTES &&
          length - ssePendingSeparatorLength(frame, length) > DOWNLOAD_EVENT_FRAME_BYTES
        ) {
          throw new Error("Download event frame exceeds the stream buffer limit");
        }
      }
    }
  } catch (error) {
    cancelReader();
    if (!signal?.aborted) throw error;
  } finally {
    signal?.removeEventListener("abort", cancelReader);
    if (signal?.aborted) cancelReader();
    reader.releaseLock();
  }
}

function sseLineEndingLength(frame: Uint8Array, end: number): number {
  if (frame[end - 1] !== SSE_LF) return 0;
  return frame[end - 2] === SSE_CR ? 2 : 1;
}

function sseSeparatorLength(frame: Uint8Array, length: number): number {
  const ending = sseLineEndingLength(frame, length);
  const preceding = ending === 0 ? 0 : sseLineEndingLength(frame, length - ending);
  return preceding === 0 ? 0 : ending + preceding;
}

function ssePendingSeparatorLength(frame: Uint8Array, length: number): number {
  return frame[length - 1] === SSE_CR
    ? 1 + sseLineEndingLength(frame, length - 1)
    : sseLineEndingLength(frame, length);
}

function parseDownloadEventFrame(frame: string): { event: DownloadEvent; cursor?: string } | undefined {
  const data = frame
    .split(/\r?\n/)
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).trimStart())
    .join("\n");
  if (!data) {
    return undefined;
  }
  // Preserve the server's opaque SSE cursor verbatim. Rebuilding it from the
  // JSON numeric revision loses precision above JavaScript's safe integer range.
  const cursor = frame.split(/\r?\n/)
    .filter((line) => line.startsWith("id:"))
    .map((line) => line.slice(3).replace(/^ /, ""))
    .filter((value) => !/[^ -~]/.test(value))
    .at(-1);
  let event: unknown;
  try {
    event = JSON.parse(data);
  } catch {
    throw new Error("Download event frame contains invalid JSON");
  }
  if (!isDownloadEvent(event)) throw new Error("Download event frame has an invalid payload");
  return { event, cursor };
}

function isDownloadEvent(event: unknown): event is DownloadEvent {
  if (
    !isRecord(event) || typeof event.id !== "number" ||
    !Number.isInteger(event.id) || event.id < 0 ||
    typeof event.epoch !== "string" || event.epoch === ""
  ) return false;
  if (event.type === "download.changed" || event.type === "download.removed") {
    return typeof event.downloadId === "string" && event.downloadId !== "";
  }
  return event.type === "sync.reset" && (
    event.reason === "initial" || event.reason === "reconnect" ||
    event.reason === "lagged" || event.reason === "epoch-changed" || event.reason === "bulk-change"
  ) && (event.missed === undefined || (
    typeof event.missed === "number" && Number.isInteger(event.missed) && event.missed >= 0
  ));
}

function parseApiEnvelope<T>(
  method: string,
  path: string,
  response: Response,
  text: string
): (ApiEnvelope<T> & ApiError) | undefined {
  if (!text) {
    return undefined;
  }
  if (!isJsonResponse(response, text)) {
    throw new Error(`${method} ${path} returned ${response.status} ${response.statusText || "response"} with ${describeContentType(response)}; expected a REST JSON envelope`);
  }
  try {
    return JSON.parse(text) as ApiEnvelope<T> & ApiError;
  } catch (caught) {
    const message = caught instanceof Error ? caught.message : String(caught);
    throw new Error(`${method} ${path} returned invalid JSON: ${message}`);
  }
}

function isJsonResponse(response: Response, text: string): boolean {
  const contentType = response.headers.get("Content-Type") ?? "";
  return /\bapplication\/json\b|\+json\b/i.test(contentType) || /^[\s]*[{[]/.test(text);
}

function isEventStreamResponse(response: Response): boolean {
  return (response.headers.get("Content-Type") ?? "").toLowerCase().startsWith("text/event-stream");
}

function describeContentType(response: Response): string {
  return response.headers.get("Content-Type") || "a non-JSON body";
}
