import type { SupportReport } from "../../src/api";

export const supportReportFixture: SupportReport = {
  schema: "emulebb.support-diagnostics/2",
  capturedAt: 1794657600,
  build: { version: "0.1.2", channel: "development", sourceRevision: "unknown" },
  included: "Build and capture details, log limits and counts, event times, severity, components, categories and OS error summaries. Slow delivery timings and deferred cleanup counts may appear.",
  excluded: ["credentials", "configuration", "paths", "peer identifiers", "content identifiers", "free-form messages"],
  limits: { maxReadBytes: 262144, maxSegments: 2, maxRecords: 200 },
  snapshot: { bytesRead: 262144, segmentsRead: 1, truncated: true, malformedRecordsOmitted: 2, readIssues: 1 },
  recentLogs: [
    { timestamp: 1794657597, level: "INFO", component: "ed2k", eventCode: "delivery_io_slow",
      errorPresent: false, osError: null, timing: { dispatchMs: 4, elapsedMs: 380 } },
    { timestamp: 1794657598, level: "DEBUG", component: "core", eventCode: "download_cleanup_capacity_deferred",
      errorPresent: false, osError: null, deferredJobs: 3 },
    { timestamp: 1794657599, level: "WARN", component: "daemon", eventCode: "free_form_details_omitted",
      errorPresent: true, osError: { code: 13, kind: "PermissionDenied" } }
  ]
};
