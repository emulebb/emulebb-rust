import { useCallback, useRef, useState } from "preact/hooks";

export type SearchDownloadOutcome = "queued" | "existing";
export type AcceptedSearchDownload = { jobId: string; outcome: SearchDownloadOutcome };
export type SearchDownloadStatus = symbol | AcceptedSearchDownload;

export const searchDownloadOutcomeLabels: Record<SearchDownloadOutcome, string> = {
  queued: "Queued",
  existing: "Already in downloads"
};

export function searchDownloadKey(searchId: string, resultId: string) {
  return JSON.stringify([searchId, resultId]);
}

export function useSearchDownloads() {
  const requests = useRef(new Map<string, SearchDownloadStatus>());
  const [status, setStatus] = useState<ReadonlyMap<string, SearchDownloadStatus>>(requests.current);

  const replaceRequests = useCallback((next: Map<string, SearchDownloadStatus>) => {
    requests.current = next;
    setStatus(next);
  }, []);

  const updateRequest = useCallback((key: string, value?: SearchDownloadStatus) => {
    const next = new Map(requests.current);
    if (value === undefined) next.delete(key);
    else next.set(key, value);
    replaceRequests(next);
  }, [replaceRequests]);

  const queue = useCallback(async (
    key: string, signal: AbortSignal, create: () => Promise<AcceptedSearchDownload>
  ) => {
    if (signal.aborted || requests.current.has(key)) return;
    const pending = Symbol();
    updateRequest(key, pending);
    try {
      const accepted = await create();
      if (signal.aborted) return;
      updateRequest(key, accepted);
      return accepted.outcome;
    } finally {
      if (requests.current.get(key) === pending) updateRequest(key);
    }
  }, [updateRequest]);

  const forget = useCallback((jobId: string) => {
    const next = new Map(requests.current);
    for (const [key, value] of next) {
      if (typeof value !== "symbol" && value.jobId === jobId) next.delete(key);
    }
    if (next.size !== requests.current.size) replaceRequests(next);
  }, [replaceRequests]);

  const reset = useCallback(() => replaceRequests(new Map()), [replaceRequests]);

  return { status, queue, forget, reset };
}
