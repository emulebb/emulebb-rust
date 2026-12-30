import { useCallback, useLayoutEffect, useRef, useState } from "preact/hooks";
import { pathForRoute, routeFromPathname, type AppRoute } from "./routes";

type BrowserRoute = AppRoute & { notFound?: true };
type RestoreFocus = () => void;

// Store only a numeric position. Drafts, focus targets and session state stay
// in memory, never in the URL, browser history state or web storage.
function position(): number | null {
  const index = window.history.state?.emulebbRouteIndex;
  return Number.isSafeInteger(index) ? index : null;
}

function readRoute(): BrowserRoute {
  return routeFromPathname(window.location.pathname, window.location.search)
    ?? { tab: "overview", notFound: true };
}

function acceptRoute(route: BrowserRoute, index: number) {
  const path = route.notFound ? window.location.pathname : pathForRoute({ ...route, rootId: undefined });
  const url = path + window.location.search + window.location.hash;
  if (position() !== index || window.location.pathname !== path) {
    window.history.replaceState({ ...window.history.state, emulebbRouteIndex: index }, "", url);
  }
  return { index, url };
}

export function useBrowserRoute(onNavigate: () => void, closeMenus: () => void) {
  const [route, setRoute] = useState(readRoute);
  const accepted = useRef({ index: position() ?? 0, url: "" });
  const restoring = useRef(false);
  const draft = useRef<RestoreFocus | null>(null);
  const registerSettingsDraft = useCallback((restore: RestoreFocus | null) => {
    draft.current = restore;
  }, []);

  const restoreDraft = useCallback(() => {
    closeMenus();
    const focus = draft.current;
    window.setTimeout(() => {
      if (focus && draft.current === focus) focus();
    }, 0);
  }, [closeMenus]);

  const canLeave = useCallback((next: BrowserRoute) =>
    next.tab === "settings" || !draft.current ||
    window.confirm("Leave Settings and discard unsaved edits? A save already sent may still complete."), []);

  const navigate = useCallback((next: AppRoute, replace = false, suffix?: string) => {
    if (restoring.current) return false;
    if (!canLeave(next)) {
      restoreDraft();
      return false;
    }
    const path = pathForRoute(next);
    const currentSuffix = window.location.search + window.location.hash;
    const currentPath = window.location.pathname + (next.tab === "library" ? currentSuffix : "");
    if (currentPath !== path || (suffix !== undefined && suffix !== currentSuffix)) {
      const index = accepted.current.index + (replace ? 0 : 1);
      const url = path + (suffix ?? "");
      window.history[replace ? "replaceState" : "pushState"]({ emulebbRouteIndex: index }, "", url);
      accepted.current = { index, url };
    }
    onNavigate();
    setRoute(next);
    return true;
  }, [canLeave, onNavigate, restoreDraft]);

  useLayoutEffect(() => {
    accepted.current = acceptRoute(readRoute(), accepted.current.index);
    const syncRoute = () => {
      const previous = accepted.current;
      const index = position();
      if (restoring.current && index === previous.index) {
        restoring.current = false;
        restoreDraft();
        return;
      }
      restoring.current = false;
      const next = readRoute();
      if (!canLeave(next)) {
        // popstate fires after the traversal. Undo exactly that movement so
        // Cancel leaves both Back and Forward entries intact.
        if (index !== null && index !== previous.index) {
          restoring.current = true;
          window.history.go(previous.index - index);
        } else {
          // An unnumbered same-document entry has no reliable direction.
          window.history.pushState({ emulebbRouteIndex: previous.index }, "", previous.url);
          restoreDraft();
        }
        return;
      }
      accepted.current = acceptRoute(next, index ?? previous.index + 1);
      onNavigate();
      setRoute(next);
    };
    window.addEventListener("popstate", syncRoute);
    return () => window.removeEventListener("popstate", syncRoute);
  }, [canLeave, onNavigate, restoreDraft]);

  return { route, navigate, registerSettingsDraft };
}
