import type { SearchLocalEvidence } from "../../src/api";

export const emptySearchLocalEvidence: SearchLocalEvidence = {
  inLibrary: false,
  onDisk: false,
  shared: false,
  downloadId: null,
  lastCompletedAt: null,
  lastCancellation: null
};
