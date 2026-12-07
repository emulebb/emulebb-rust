import { useCallback, useRef, useState } from "preact/hooks";

export type SearchDownloadOutcome = "queued" | "existing";

export const searchDownloadOutcomeLabels: Record<SearchDownloadOutcome, string> = {
  queued: "Queued",
  existing: "Already in downloads"
};

export function searchDownloadKey(searchId: string, resultId: string) {
  return JSON.stringify([searchId, resultId]);
}

export function useSearchDownloads() {
  // Search results report current job membership. This map only owns unsettled requests.
  const requests = useRef(new Map<string, symbol>());
  const [pending, setPending] = useState<ReadonlyMap<string, symbol>>(requests.current);

  const replaceRequests = useCallback((next: Map<string, symbol>) => {
    requests.current = next;
    setPending(next);
  }, []);

  const updateRequest = useCallback((key: string, value?: symbol) => {
    const next = new Map(requests.current);
    if (value === undefined) next.delete(key);
    else next.set(key, value);
    replaceRequests(next);
  }, [replaceRequests]);

  const queue = useCallback(async (
    key: string, signal: AbortSignal, create: (signal: AbortSignal) => Promise<SearchDownloadOutcome>
  ) => {
    if (signal.aborted || requests.current.has(key)) return;
    const token = Symbol();
    updateRequest(key, token);
    try {
      const outcome = await create(signal);
      if (!signal.aborted && requests.current.get(key) === token) return outcome;
    } finally {
      if (requests.current.get(key) === token) updateRequest(key);
    }
  }, [updateRequest]);

  const reset = useCallback(() => replaceRequests(new Map()), [replaceRequests]);

  return { pending, queue, reset };
}
