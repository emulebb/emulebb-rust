export type Tab =
  | "overview"
  | "downloads"
  | "search"
  | "sharing"
  | "library"
  | "uploads"
  | "network"
  | "servers"
  | "kad"
  | "categories"
  | "friends"
  | "settings"
  | "diagnostics"
  | "logs";

export type AppRoute = {
  tab: Tab;
  searchId?: string;
  downloadId?: string;
  fileHash?: string;
  rootId?: string;
};

const TAB_PATHS: Record<Tab, string> = {
  overview: "/",
  downloads: "/downloads",
  search: "/searches",
  sharing: "/sharing",
  "library": "/library",
  uploads: "/uploads",
  network: "/network",
  servers: "/servers",
  kad: "/kad",
  categories: "/categories",
  friends: "/friends",
  settings: "/settings",
  diagnostics: "/diagnostics",
  logs: "/logs"
};

const PATH_TABS = new Map(Object.entries(TAB_PATHS).map(([tab, path]) => [path, tab as Tab]));

export function routeFromPathname(pathname: string, search = ""): AppRoute | null {
  const normalized = normalizePathname(pathname);
  const fileMatch = /^\/library\/([0-9a-fA-F]{32})$/.exec(normalized);
  if (normalized === TAB_PATHS.library || fileMatch) {
    const ids = new URLSearchParams(search).getAll("rootId");
    if (ids.length > 1 || (ids.length && !isResourceId(ids[0]))) return null;
    return { tab: "library", fileHash: fileMatch?.[1].toLowerCase(), rootId: ids[0] };
  }
  const tab = PATH_TABS.get(normalized);
  if (tab) {
    return { tab };
  }

  const searchMatch = /^\/searches\/([1-9]\d*)$/.exec(normalized);
  if (searchMatch && isSearchId(searchMatch[1])) return { tab: "search", searchId: searchMatch[1] };

  const downloadMatch = /^\/downloads\/([1-9]\d{0,18})$/.exec(normalized);
  if (downloadMatch && isResourceId(downloadMatch[1])) {
    return { tab: "downloads", downloadId: downloadMatch[1] };
  }
  return null;
}

export function pathForTab(tab: Tab): string {
  return TAB_PATHS[tab];
}

export function pathForSearch(searchId: string): string {
  if (!isSearchId(searchId)) {
    throw new Error(`Invalid search session id: ${searchId}`);
  }
  return `/searches/${searchId}`;
}

export function pathForRoute(route: AppRoute): string {
  if (route.tab === "search" && route.searchId) return pathForSearch(route.searchId);
  if (route.tab === "downloads" && route.downloadId) return pathForDownload(route.downloadId);
  if (route.tab === "library") {
    const path = route.fileHash ? pathForLibraryFile(route.fileHash) : pathForTab("library");
    return route.rootId ? `${path}?rootId=${encodeURIComponent(route.rootId)}` : path;
  }
  return pathForTab(route.tab);
}

export function pathForDownload(downloadId: string): string {
  if (!isResourceId(downloadId)) throw new Error(`Invalid download id: ${downloadId}`);
  return `/downloads/${downloadId}`;
}

export function pathForLibraryFile(fileHash: string): string {
  if (!/^[0-9a-fA-F]{32}$/.test(fileHash)) throw new Error(`Invalid library file hash: ${fileHash}`);
  return `/library/${fileHash.toLowerCase()}`;
}

function isResourceId(value: string): boolean {
  return /^[1-9]\d{0,18}$/.test(value) && BigInt(value) <= 9_223_372_036_854_775_807n;
}

function normalizePathname(pathname: string): string {
  if (!pathname.startsWith("/")) {
    return "/";
  }
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

function isSearchId(value: string): boolean {
  if (!/^[1-9]\d*$/.test(value)) {
    return false;
  }
  const numeric = Number(value);
  return Number.isSafeInteger(numeric) && numeric <= 0xffff_ffff;
}
