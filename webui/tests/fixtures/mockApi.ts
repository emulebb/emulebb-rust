import type { Category, Upload, LibraryFileDetail, SearchItem } from "../../src/api";
import ipFilterStatus from "./ip-filter.json" with { type: "json" };
import kadSnapshot from "./kad.json" with { type: "json" };
import { settingsFixture, settingsSurfaceFixture, applySettingsFixture } from "./settings";
import type { Route } from "@playwright/test";

export type RecordedApiRequest = {
  method: string;
  path: string;
  query: string;
  headers: Record<string, string>;
  body: string | null;
};

const transferHash = "00112233445566778899AABBCCDDEEFF";
const sharedFileHash = "ffeeddccbbaa99887766554433221100";
const secondSharedFileHash = "0123456789abcdeffedcba9876543210";
const longSharedRoot =
  "\\\\?\\F:\\Sample\\Shared\\Deep Library Root With Long Name\\Album Archive Segment With A Very Long Folder Name\\Leaf Collection";

export function uploadFixture(overrides: Partial<Upload> = {}): Upload {
  return { id: "12345678-1234-4234-8234-123456789abc", userHash: null,
    clientSoftware: "Sample Client", uploadState: "uploading", uploadRateBytesPerSec: 8192,
    sessionUploadedBytes: 4096, waitTimeSeconds: 12, uploadDurationSeconds: 3,
    address: "192.0.2.10", port: 4662, lowId: null, friendSlot: false, connected: true,
    requestedFileHash: sharedFileHash, requestedFileName: "Shared Sample.bin", requestedFileSizeBytes: 4096,
    filePartsAvailable: 1, filePartsTotal: 1, queueRank: null, ...overrides };
}

const snapshot = {
  app: { version: "0.1.0-beta.2" },
  status: {
    lifecycle: { state: "running" },
    runtimeDiagnostics: {
      sharedFileCount: 1,
      sharedHashingCount: 1,
      sharedDirectoryReloadProgress: {
        phase: "hashing",
        running: true,
        plannedHashCount: 3,
        activeHashCount: 1,
        hashedCount: 1,
        plannedReadBytes: 24576,
        completedReadBytes: 12288,
        readRateBytesPerSec: 4096
      },
      ed2kPublish: { phase: "published", publishedEntries: 1 },
      kadPublish: { phase: "waiting" },
      downloadEvents: {
        enabled: true,
        stream: "sse",
        epoch: "00000000-0000-4000-8000-000000000001",
        channelCapacity: 1024,
        queuedEventCount: 0,
        subscriberCount: 1,
        latestEventId: 0,
        nextEventId: 1,
        resumeBehavior: "reset"
      }
    },
    stats: {
      activeUploads: 2,
      waitingUploads: 3,
      downloadSpeedKiBps: 2,
      uploadSpeedKiBps: 1
    },
    servers: {
      connected: true,
      connecting: false,
      currentServer: { endpoint: "192.0.2.10:4661", name: "Sample Server", connected: true, current: true },
      ed2kIdState: "high",
      serverCount: 1
    }
  },
  downloads: { unfinished: 1, completed: 0 },
  searches: [],
  kad: kadSnapshot,
};

const uploadPages = {
  uploads: [uploadFixture()],
  uploadQueue: [uploadFixture({ id: "12345678-1234-4234-8234-123456789abd", address: "192.0.2.11",
    uploadState: "queued", uploadRateBytesPerSec: 0, sessionUploadedBytes: 0,
    uploadDurationSeconds: null, connected: false, queueRank: 1 })],
};

const firstLibraryFile: LibraryFileDetail = {
  hash: sharedFileHash, displayName: "Shared Sample.bin", sizeBytes: 4096,
  present: true, sharingEnabled: true, sessionUploadedBytes: 0, sessionUploadRequests: 0,
  sessionAcceptedUploads: 0, lifetimeUploadedBytes: 4096, lifetimeUploadRequests: 2,
  lifetimeAcceptedUploads: 1, lastUploadRequestedAt: null, lastUploadedAt: null,
  uploadPriority: "normal", comment: "", rating: 0,
  ed2kLink: "ed2k://|file|Shared%20Sample.bin|4096|ffeeddccbbaa99887766554433221100|/",
  publication: {
    ed2k: { state: "published", lastSuccessAt: 1_700_000_000 },
    kadKeyword: { state: "partial", publishedKeywords: 1, totalKeywords: 2, lastSuccessAt: 0 },
    kadSource: { state: "publishing", lastSuccessAt: null }
  }
};
const secondLibraryFile: LibraryFileDetail = {
  ...firstLibraryFile, hash: secondSharedFileHash, displayName: "Second Shared Sample.bin",
  ed2kLink: "ed2k://|file|Second%20Shared%20Sample.bin|4096|0123456789abcdeffedcba9876543210|/"
};

export function mockDownloadFixture() {
  return [{ id: "1", hash: transferHash.toLowerCase(), name: "Sample Transfer.bin", state: "downloading" as const, waitingReason: null,
    intent: "started" as const, progress: 0.25, downloadRateBytesPerSecond: 2048,
    observedSourceCounts: { completeSources: 1, partialSources: 3 },
    sizeBytes: 4096, category: "Sample-Category", createdAt: 1, updatedAt: 1, completedAt: null }];
}

/** Fresh mutable dashboard state for stateful browser workflow tests. */
export function mockSnapshotFixture(): typeof snapshot {
  return structuredClone(snapshot);
}

export function mockLibraryFileFixture(): LibraryFileDetail {
  return structuredClone(firstLibraryFile);
}

export function installMockApi(requests: RecordedApiRequest[]) {
  let currentSettings = settingsFixture();
  const library = [structuredClone(firstLibraryFile), structuredClone(secondLibraryFile)];
  const searches: SearchItem[] = [];
  const categories: Category[] = [{ name: "Sample-Category", tempDir: null, destinationDir: null, comment: "" }];
  let nextRootId = 3;
  let roots = [
    { id: "1", path: "C:\\Sample\\Shared", watchEnabled: false, watchState: "disabled", managed: false, shareable: true, accessible: true, scanRequired: false, lastScannedAt: null },
    { id: "2", path: longSharedRoot, watchEnabled: false, watchState: "disabled", managed: true, shareable: true, accessible: true, scanRequired: false, lastScannedAt: null }
  ];
  return async (route: Route): Promise<void> => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace(/^\/api\/v1\/?/, "");
    requests.push({
      method: request.method(),
      path,
      query: url.search,
      headers: request.headers(),
      body: request.postData()
    });

    const pageMeta = { apiVersion: "v1", nextCursor: null, hasMore: false };
    if (path === "categories" && request.method() === "GET") {
      await route.fulfill({ json: { data: categories, meta: pageMeta } });
      return;
    }
    if (path === "categories" && request.method() === "POST") {
      const data: Category = request.postDataJSON();
      categories.push(data);
      await route.fulfill({ status: 201, json: { data } });
      return;
    }
    if (path.startsWith("categories/") && request.method() === "PATCH") {
      const data = categories.find((row) => path === `categories/${encodeURIComponent(row.name)}`);
      if (!data) {
        await route.fulfill({ status: 404, json: { error: { code: "not_found", message: "Category not found" } } });
        return;
      }
      Object.assign(data, request.postDataJSON(), { name: data.name });
      await route.fulfill({ json: { data } });
      return;
    }
    if (path === "searches") {
      if (request.method() === "POST") {
        const data: SearchItem = {
          id: String(searches.length + 1), query: request.postDataJSON().query, status: "queued", resultCount: 0,
        };
        searches.unshift(data);
        await route.fulfill({ status: 201, json: { data } });
      } else {
        await route.fulfill({ json: { data: searches, meta: pageMeta } });
      }
      return;
    }
    const searchMatch = /^searches\/([0-9]+)(\/results)?$/.exec(path);
    const search = searchMatch && searches.find((item) => item.id === searchMatch[1]);
    if (request.method() === "GET" && search) {
      await route.fulfill({ json: searchMatch[2] ? { data: [], meta: pageMeta } : { data: search } });
      return;
    }
    if (request.method() === "POST" && path === "diagnostics/bundles") {
      const body = request.postDataJSON();
      const valid = body.confirmCapture === true && Number.isInteger(body.maxBytes)
        && body.maxBytes >= 65_536 && body.maxBytes <= 67_108_864;
      await route.fulfill({ status: valid ? 200 : 400, contentType: "application/json", body: JSON.stringify(valid
        ? { schema: "emulebb.diagnostic-bundle.v8", capturedAt: 1794657600, summary: { issueCount: 0 } }
        : { error: { code: "BAD_REQUEST", message: "A bounded maxBytes value is required" } }) });
      return;
    }
    if (request.method() === "GET" && path === "servers") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        data: [{ id: "1", endpoint: "192.0.2.10:4661", name: "Sample Server", connected: true, auxiliaryPorts: [4662, 4663] }],
        meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
      }) });
      return;
    }
    if (request.method() === "GET" && path === "library/roots") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        data: roots, meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
      }) });
      return;
    }
    if (request.method() === "GET" && /^library\/files\/[0-9a-f]{32}\/locations$/.test(path)) {
      const next = url.searchParams.has("cursor");
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        data: [{ path: next ? "/library/Cached-Second.bin" : "/library/Cached-First.bin", present: !next }],
        meta: { apiVersion: "v1", nextCursor: next ? null : "location-next", hasMore: !next }
      }) });
      return;
    }
    if (request.method() === "GET" && (path === "upload-queue" || path === "uploads")) {
      const waiting = path === "uploads" ? uploadPages.uploads : uploadPages.uploadQueue;
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        data: waiting, meta: { apiVersion: "v1", nextCursor: null, hasMore: false, total: waiting.length }
      }) });
      return;
    }
    if (request.method() === "POST" && path === "library/roots") {
      const body = request.postDataJSON();
      const root = { id: String(nextRootId++), path: body.path, watchEnabled: body.watchEnabled ?? false,
        watchState: body.watchEnabled ? "watching" : "disabled",
        managed: false, shareable: true, accessible: true, scanRequired: false, lastScannedAt: null };
      roots.push(root);
      await route.fulfill({ status: 201, contentType: "application/json",
        headers: { Location: `/api/v1/library/roots/${root.id}` }, body: JSON.stringify({ data: root }) });
      return;
    }
    if (/^library\/roots\/[1-9][0-9]*$/.test(path)) {
      const root = roots.find(value => value.id === path.split("/").at(-1));
      if (!root) {
        await route.fulfill({ status: 404, contentType: "application/json",
          body: JSON.stringify({ error: { code: "NOT_FOUND", message: "Library root not found" } }) });
      } else if (request.method() === "DELETE") {
        roots = roots.filter(value => value.id !== root.id);
        await route.fulfill({ status: 204, body: "" });
      } else {
        if (request.method() === "PATCH") {
          root.watchEnabled = request.postDataJSON().watchEnabled;
          root.watchState = root.watchEnabled ? "watching" : "disabled";
        }
        await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ data: root }) });
      }
      return;
    }

    if (request.method() === "GET" && (path === "library/tags" || /^library\/files\/[0-9a-f]{32}\/tags$/.test(path))) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
        data: [{ name: "Alpha" }], meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
      }) });
      return;
    }
    if (request.method() === "GET" && (path === "downloads" || /^downloads\/1\/(sources|parts|comments)$/.test(path))) {
      const data = path === "downloads"
        ? url.searchParams.get("view") === "completed" ? [] : mockDownloadFixture()
        : path.endsWith("sources") ? [{ id: "1", userName: "Sample Peer", downloadState: "downloading", downloadRateBytesPerSecond: 2048, reportedFileNames: [], reportedFileNamesHasMore: false }] : [];
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ data, meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false } }) });
      return;
    }
    if (request.method() === "POST" && /^downloads\/(start|stop|verify|remove)$/.test(path)) {
      await route.fulfill({ status: 207, contentType: "application/json", body: JSON.stringify({ data: request.postDataJSON().ids.map((id: string) => ({ id, status: "accepted", httpStatus: 202 })) }) });
      return;
    }
    if (path === "settings") {
      if (request.method() === "PATCH") {
        const patch = request.postDataJSON();
        if (patch.expectedRevision !== currentSettings.meta.settingsRevision) {
          await route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: { code: "SETTINGS_CONFLICT", message: "Saved settings changed; read the latest revision." } }) });
          return;
        }
        currentSettings = applySettingsFixture(currentSettings, patch);
      }
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(currentSettings) });
      return;
    }
    if (request.method() === "GET" && path === "library/files") {
      const row = library[url.searchParams.has("cursor") ? 1 : 0];
      const { uploadPriority, comment, rating, ed2kLink, publication, ...summary } = row;
      const more = !url.searchParams.has("cursor");
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ data: [summary],
        meta: { apiVersion: "v1", nextCursor: more ? "second-page" : null, hasMore: more, total: library.length } }) });
      return;
    }
    if (path === "library/files/sharing" && request.method() === "POST") {
      const body = request.postDataJSON();
      const data = body.hashes.map((hash: string) => { const file = library.find((file) => file.hash === hash); if (file) file.sharingEnabled = body.enabled;
        return { hash, status: file ? "accepted" : "failed", httpStatus: file ? 200 : 404 }; });
      await route.fulfill({ status: 207, contentType: "application/json", body: JSON.stringify({ data }) });
      return;
    }
    const file = library.find((file) => path === `library/files/${file.hash}`);
    if (file) {
      if (request.method() === "PATCH") {
        const body = request.postDataJSON();
        Object.assign(file,body);
        await route.fulfill({ status: 204, body: "" });
      } else await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ data: file, meta: { apiVersion: "v1" } }) });
      return;
    }
    const data = dataFor(request.method(), path);
    if (data === eventStream) {
      await route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: [
          "event: sync.reset",
          "id: 00000000-0000-4000-8000-000000000001:0",
          'data: {"id":0,"epoch":"00000000-0000-4000-8000-000000000001","type":"sync.reset","reason":"initial"}',
          "",
          ""
        ].join("\n")
      });
      return;
    }
    if (data === undefined) {
      await route.fulfill({
        status: 404,
        contentType: "application/json",
        body: JSON.stringify({ error: { code: "NOT_FOUND", message: `No fixture for ${path}` } })
      });
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ data })
    });
  };
}

const eventStream = Symbol("eventStream");

function dataFor(method: string, path: string): unknown {
  if (method === "POST" && path === "ip-filter/operations/reload") {
    return { ...ipFilterStatus, rangeCount: 42, loadedSha256: "ab".repeat(32) };
  }
  if (method !== "GET") {
    return {};
  }
  switch (path) {
    case "events":
      return eventStream;
    case "events/status":
      return snapshot.status.runtimeDiagnostics.downloadEvents;
    case "snapshot":
      return snapshot;
    case "kad/nodes":
      return { items: [] };
    case "logs":
      return { items: [{ timestamp: 1_767_225_600, level: "INFO", message: "Sample log entry" }] };
    case "library/scan":
      return {
        hashingCount: 1,
        reloadProgress: {
          phase: "hashing",
          running: true,
          pending: false,
          scannedCount: 12,
          plannedHashCount: 3,
          activeHashCount: 1,
          hashedCount: 1,
          failedHashCount: 0,
          reusedCount: 8,
          newCount: 2,
          changedCount: 1,
          skippedIntakeCount: 0,
          prunedCount: 0,
          diskCount: 1,
          plannedHashBytes: 12288,
          completedHashBytes: 4096,
          plannedReadBytes: 24576,
          completedReadBytes: 12288,
          readRateBytesPerSec: 4096,
          active: [
            {
              id: "hash-000002",
              diskKey: "C:",
              path: "\\\\?\\C:\\Sample\\Shared\\Hashing Now.bin",
              name: "Hashing Now.bin",
              sizeBytes: 4096,
              reason: "new",
              stage: "aich",
              stageReadBytes: 2048,
              stageTotalBytes: 4096,
              readBytes: 6144,
              readBytesTotal: 8192,
              readRateBytesPerSec: 4096
            }
          ],
          recent: [
            {
              id: "hash-000001",
              diskKey: "C:",
              path: "C:\\Sample\\Shared\\Recently Hashed.bin",
              name: "Recently Hashed.bin",
              sizeBytes: 4096,
              reason: "new",
              result: "ok",
              hash: "11223344556677889900AABBCCDDEEFF",
              readBytes: 8192,
              readBytesTotal: 8192,
              durationMs: 2000,
              averageReadRateBytesPerSec: 4096
            }
          ],
          upcoming: [
            {
              id: "hash-000003",
              diskKey: "C:",
              path: "\\\\?\\C:\\Sample\\Shared\\Queued Next.bin",
              name: "Queued Next.bin",
              sizeBytes: 4096,
              reason: "changed",
              order: 2
            }
          ],
          disks: [
            {
              diskKey: "C:",
              plannedCount: 3,
              activeCount: 1,
              completedCount: 1,
              failedCount: 0,
              queuedCount: 1,
              plannedReadBytes: 24576,
              completedReadBytes: 12288,
              readRateBytesPerSec: 4096,
              currentPath: "\\\\?\\C:\\Sample\\Shared\\Hashing Now.bin",
              currentName: "Hashing Now.bin",
              currentStage: "aich"
            }
          ]
        }
      };
    case "library/ignores":
      return {
        custom: [{ pattern: "*.private.bin" }],
        defaults: [
          {
            key: "mfc-runtime-database",
            matchKind: "file-name",
            pattern: "downloads.met",
            enabled: true
          },
          {
            key: "operating-system-noise",
            matchKind: "file-name",
            pattern: "Thumbs.db",
            enabled: false
          }
        ]
      };
    case "friends":
      return { items: [] };
    case "ip-filter":
      return ipFilterStatus;
    case "network":
      return {
        diagnostics: {
          readiness: "ready",
          buddyServing: { eligible: true, capacity: 8, limitingFactor: "hardCeiling", active: 2, pending: 1, available: 5, oldestSecs: 70,
            admitted: 3, refused: 1, expired: 0, callbacks: 3, reasks: 1, dropped: 2, limited: 1, written: 3, forwardedBytes: 120,
          rendezvous: { received: 12, queued: 5, written: 4, hints: 2, punches: 2, failures: 2,
            incompatible: 2, refused: 1, unknown: 1, limited: 2, malformed: 1, expired: 1 } },
          forwardedPort: { source: "configured", status: "configured", port: null, bindConflict: false,
          lastConfirmedAtUnixSecs: null, lastChangedAtUnixSecs: null },
          egress: {
            ed2kServer: { source: "ed2k_server", publicIp: "203.0.113.10", observedAtUnixSecs: 1_800_000_000 },
            stun: null
          },
          ed2kServerVerdict: "high_id",
          ed2kCallbackRefreshPending: false,
          kadTcpVerdict: "open", kadUdpVerdict: "open",
          endpoints: [
            { role: "ed2k_peer_tcp", localAddress: "192.0.2.10:20019", advertisedPort: 20019,
              gatewayGrant: null, inbound: { status: "unknown" } },
            { role: "kad_udp", localAddress: "192.0.2.10:20020", advertisedPort: 20020,
              gatewayGrant: null, inbound: { status: "peer_verified", externalAddress: "203.0.113.10:20020", observedAtUnixSecs: 1_800_000_010 } }
          ]
        },
        ports: {
          tcp: 20019,
          udp: 20020,
          serverUdp: null
        },
        binding: {
          configuredAddress: "192.0.2.10",
          configuredInterfaceId: "test-adapter",
          configuredInterfaceName: "Test Adapter",
          activeConfiguredAddress: "192.0.2.10",
          activeInterfaceId: "test-adapter",
          activeInterfaceName: "Test Adapter",
          activeInterfaceIndex: 12,
          resolveResult: "resolved"
        },
        vpnGuard: {
          enabled: true,
          mode: "block",
          allowedPublicIpCidrs: ["8.8.8.0/24"],
          startupBlocked: false,
          startupBlockReason: "",
          publicIp: "203.0.113.10",
          egressVerified: true,
          egressBlockReason: "",
          stunProbe: { attempted: true, succeeded: true, publicIp: "203.0.113.10", provider: "stun", error: null },
          httpProbe: { attempted: true, succeeded: true, publicIp: "203.0.113.10", provider: "http", error: null }
        }
      };
    case "nat":
      return {
        enabled: true,
        gatewayDiscovered: true,
        backend: "upnp",
        protocol: "upnp_igd",
        bindIp: "192.0.2.10",
        pcpServerIp: null,
        igdIp: "192.0.2.1",
        minissdpdSocket: null,
        ssdpLocalPort: null,
        externalIpOverride: null,
        gateway: {
          backend: "upnp",
          controlUrl: "http://192.0.2.1:5000/rootDesc.xml",
          localIp: "192.0.2.10",
          gatewayIp: "192.0.2.1",
          externalIp: "203.0.113.10"
        },
        mappings: [
          {
            name: "ed2k_tcp",
            protocol: "tcp",
            localAddr: "192.0.2.10:20019",
            externalAddr: "203.0.113.10:20019",
            leaseKind: "finite",
            leaseExpiresInSecs: 1800,
            backend: "upnp"
          },
          {
            name: "kad_udp",
            protocol: "udp",
            localAddr: "192.0.2.10:20020",
            externalAddr: "203.0.113.10:20020",
            leaseKind: "permanent",
            leaseExpiresInSecs: null,
            backend: "upnp"
          }
        ],
        observedExternalAddresses: ["203.0.113.10"],
        lastRefreshUnixSecs: 1784390000,
        lastError: null
      };
    case "vpn-guard":
      return {
        enabled: true,
        mode: "block",
        allowedPublicIpCidrs: ["8.8.8.0/24"],
        startupBlocked: false,
        startupBlockReason: "",
        publicIp: "203.0.113.10",
        egressVerified: true,
        egressBlockReason: "",
        stunProbe: {
          attempted: true,
          succeeded: true,
          publicIp: "203.0.113.10",
          provider: "stun",
          error: null
        },
        httpProbe: {
          attempted: true,
          succeeded: true,
          publicIp: "203.0.113.10",
          provider: "http",
          error: null
        }
      };
    case "settings/surface":
      return settingsSurfaceFixture;
    case "uploads/12345678-1234-4234-8234-123456789abc":
      return { ...uploadPages.uploads[0], scoreBreakdown: uploadScore(100) };
    case "upload-queue/12345678-1234-4234-8234-123456789abd":
      return { ...uploadPages.uploadQueue[0], scoreBreakdown: uploadScore(50) };
    case "app":
      return {
        name: "eMuleBB",
        version: "0.1.0-beta.2",
        apiVersion: "v1",
        capabilities: { downloads: true, "downloads.sse": true, "downloads.sse.status": true }
      };
    case "capabilities":
      return { contractVersion: "2.0.0", apiVersion: "v1", capabilities: ["downloads", "downloads.sse", "downloads.sse.status"] };
    case "diagnostics":
      return snapshot.status.runtimeDiagnostics;
    case "downloads/1":
      return { ...mockDownloadFixture()[0], payloadVerified: false, delivery: { path: null, displayPath: null, state: "pending", ownership: "none" }, failure: null };
    default:
      return undefined;
  }
}

export function uploadScore(score: number) {
  return { score, creditRatio: 2, filePriorityScore: 1, lowRatioApplied: false,
    lowRatioBonus: 0, lowIdPenaltyApplied: false, lowIdDivisor: 1, oldClientPenaltyApplied: false };
}
