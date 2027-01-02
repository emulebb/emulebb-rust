import { describe, expect, it } from "vitest";

import { pathForRoute, pathForSearch, pathForTab, routeFromPathname } from "../../src/routes";

describe("WebUI routes", () => {
  it("maps primary views to stable paths", () => {
    expect(routeFromPathname("/")).toEqual({ tab: "overview" });
    expect(routeFromPathname("/downloads")).toEqual({ tab: "downloads" });
    expect(routeFromPathname("/library/")).toEqual({ tab: "library" });
    expect(pathForTab("settings")).toBe("/settings");
  });

  it("round-trips a selected search session", () => {
    const route = routeFromPathname("/searches/17");
    expect(route).toEqual({ tab: "search", searchId: "17" });
    expect(pathForRoute(route!)).toBe("/searches/17");
    expect(pathForSearch("4294967295")).toBe("/searches/4294967295");
  });

  it("rejects unknown paths and invalid search ids", () => {
    expect(routeFromPathname("/unknown")).toBeNull();
    expect(routeFromPathname("/searches/0")).toBeNull();
    expect(routeFromPathname("/searches/01")).toBeNull();
    expect(routeFromPathname("/searches/4294967296")).toBeNull();
    expect(() => pathForSearch("not-a-number")).toThrow("Invalid search session id");
  });

  it("round-trips a download detail independently of layout", () => {
    const route = routeFromPathname("/downloads/17");
    expect(route).toEqual({ tab: "downloads", downloadId: "17" });
    expect(pathForRoute(route!)).toBe("/downloads/17");
    expect(routeFromPathname("/downloads/0")).toBeNull();
    expect(routeFromPathname("/downloads/01")).toBeNull();
  });

  it("round-trips a library file by its hash", () => {
    const fileHash = "ffeeddccbbaa99887766554433221100";
    const route = routeFromPathname(`/library/${fileHash}`);
    expect(route).toEqual({ tab: "library", fileHash });
    expect(pathForRoute(route!)).toBe(`/library/${fileHash}`);
    expect(pathForRoute(routeFromPathname(`/library/${fileHash.toUpperCase()}`)!)).toBe(`/library/${fileHash}`);
    expect(routeFromPathname("/library/ffee")).toBeNull();
  });

  it("preserves a single exact root id on the Library and file detail routes", () => {
    for (const path of ["/library", "/library/" + "ab".repeat(16)]) {
      const query = "?rootId=9223372036854775807";
      expect(pathForRoute(routeFromPathname(path, query)!)).toBe(path + query);
      for (const invalid of ["0", "01", "1&rootId=2", "9223372036854775808", "x"]) {
        expect(routeFromPathname(path, "?rootId=" + invalid)).toBeNull();
      }
    }
  });

  it("rejects removed mobile routes", () => {
    for (const path of ["/mobile", "/mobile/more", "/mobile/searches", "/mobile/searches/17"]) {
      expect(routeFromPathname(path)).toBeNull();
    }
  });
});
