import { createContext } from "preact";
import { useCallback, useContext, useLayoutEffect, useRef, useState } from "preact/hooks";

export const PageVisible = createContext(true);

/** A single visibility listener serves every active view without remounting it. */
export function usePageVisible() {
  const [visible, setVisible] = useState(() => !document.hidden);
  useLayoutEffect(() => {
    const update = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", update);
    update();
    return () => document.removeEventListener("visibilitychange", update);
  }, []);
  return visible;
}

/** One deadline per visible download view. A burst can advance the next
 * read once, never postpone the fallback or queue individual events. */
export function useDownloadInvalidation(target: "downloads" | "preview" | null, fallbackMs: number, session: AbortSignal) {
  const [generation, setGeneration] = useState(0);
  const request = useRef<((immediate: boolean) => void) | null>(null);
  const invalidate = useCallback(() => request.current?.(false), []);
  const refreshNow = useCallback(() => request.current?.(true), []);
  useLayoutEffect(() => {
    if (!target || session.aborted) return;
    let timer: number;
    let due: number;
    const schedule = (delay: number) => {
      window.clearTimeout(timer);
      due = performance.now() + delay;
      timer = window.setTimeout(refresh, delay);
    };
    const refresh = () => {
      if (session.aborted || document.hidden) return;
      setGeneration((current) => current + 1);
      schedule(fallbackMs);
    };
    request.current = (immediate) => {
      if (immediate) refresh();
      else if (due - performance.now() > 1500) schedule(1500);
    };
    // Enabling a read already takes one snapshot, including on resume.
    schedule(fallbackMs);
    return () => {
      request.current = null;
      window.clearTimeout(timer);
    };
  }, [target, fallbackMs, session]);
  return { generation, invalidate, refreshNow };
}

/** Keep one read in flight for the current query and coalesce updates during it. */
export function useRefreshRead(reader: ((signal: AbortSignal) => Promise<void>) | null, generation: number) {
  const read = useContext(PageVisible) ? reader : null;
  const request = useRef<(() => void) | null>(null);

  useLayoutEffect(() => {
    if (!read) return;
    const controller = new AbortController();
    let busy = false;
    let pending = false;
    request.current = () => {
      if (busy) {
        pending = true;
        return;
      }
      busy = true;
      void read(controller.signal).finally(() => {
        busy = false;
        if (pending && !controller.signal.aborted) {
          pending = false;
          request.current?.();
        }
      });
    };
    return () => {
      request.current = null;
      controller.abort();
    };
  }, [read]);

  useLayoutEffect(() => {
    request.current?.();
  }, [read, generation]);
}
