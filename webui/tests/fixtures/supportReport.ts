import type { SupportReport } from "../../src/api";

export const supportReportFixture: SupportReport = {
  schema: "emulebb.support-diagnostics/2",
  capturedAt: 1794657600,
  build: { version: "0.1.2", channel: "development", sourceRevision: "unknown" },
  included: "Bounded timestamp, severity, component, safe event category and OS error summaries only",
  excluded: ["credentials", "configuration", "paths", "peer identifiers", "content identifiers", "free-form messages"],
  limits: { maxReadBytes: 262144, maxSegments: 2, maxRecords: 200 },
  snapshot: { bytesRead: 262144, segmentsRead: 1, truncated: true, malformedRecordsOmitted: 2, readIssues: 1 },
  recentLogs: [
    { timestamp: 1794657599, level: "WARN", component: "daemon", eventCode: "free_form_details_omitted",
      errorPresent: true, osError: { code: 13, kind: "PermissionDenied" } }
  ]
};
