import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "../../src/app";
import { RestClient, RestError, type CursorPage, type SearchItem, type SearchResult } from "../../src/api";
import { createAppearance } from "../../src/appearance";
import { emptySearchLocalEvidence } from "../fixtures/searchLocalEvidence";

afterEach(() => {
  window.history.replaceState(null, "", "/");
  window.sessionStorage.clear();
  vi.unstubAllGlobals();
});

function search(id: string): SearchItem {
  return { id, query: `Session ${id}`, status: "completed", resultCount: 1 };
}

function result(id: string): SearchResult {
  return {
    id: "11", hash: "a".repeat(32), displayName: `Result ${id}.bin`,
    sizeBytes: "1", reportedSourceCounts: null, rating: null, local: emptySearchLocalEvidence
  };
}

function goTo(path: string) {
  window.history.pushState(null, "", path);
  fireEvent.popState(window);
}

function sessionAction(name: string) {
  const disclosure = screen.getByText("Session actions").closest("details");
  if (disclosure) disclosure.open = true;
  fireEvent.click(screen.getByRole("button", { name }));
}

function mount() {
  const media = { matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() } as unknown as MediaQueryList;
  vi.stubGlobal("matchMedia", () => media);
  vi.spyOn(window, "confirm").mockReturnValue(true);
  window.history.replaceState(null, "", "/searches/7");
  window.sessionStorage.setItem("emulebb.webui.apiKey", "test-key");

  const sessions = new Map(["9", "8", "7"].map((id) => [id, search(id)]));
  const headerErrors = new Map<string, RestError>();
  let acknowledge!: (value: { ok: true }) => void;
  const receipt = new Promise<{ ok: true }>((resolve) => { acknowledge = resolve; });
  const remove = vi.spyOn(RestClient.prototype, "delete").mockImplementation(async <T,>() => await receipt as T);
  vi.spyOn(RestClient.prototype, "get").mockImplementation(async <T,>(path: string) => {
    if (path === "app") return { version: "test" } as T;
    if (path === "capabilities" || path === "snapshot?limit=500") return {} as T;
    const id = /^searches\/(\d+)$/.exec(path)?.[1];
    if (id) {
      const error = headerErrors.get(id);
      if (error) throw error;
      const session = sessions.get(id);
      if (!session) throw new RestError("Search session is gone", 404, "NOT_FOUND");
      return session as T;
    }
    throw new Error(`Unexpected GET ${path}`);
  });
  vi.spyOn(RestClient.prototype, "getPage").mockImplementation(async <T,>(path: string) => {
    const id = /^searches\/(\d+)\/results\?/.exec(path)?.[1];
    const data: unknown[] = path.startsWith("searches?") ? [...sessions.values()] : id ? [result(id)] : [];
    return { data: data as T[], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } } satisfies CursorPage<T>;
  });
  render(<App appearance={createAppearance(document.documentElement, () => window.sessionStorage, media)} />);
  return { sessions, headerErrors, remove, acknowledge };
}

describe("Search session ownership", () => {
  it("keeps the current Search when a different session's delete finishes", async () => {
    const { sessions, remove, acknowledge } = mount();
    await screen.findByText("Result 7.bin");

    sessionAction("Delete session");
    await waitFor(() => expect(remove).toHaveBeenCalledWith("searches/7"));
    goTo("/searches/8");
    await screen.findByText("Result 8.bin");

    sessions.delete("7");
    await act(async () => { acknowledge({ ok: true }); });
    await screen.findByText("Search session deleted");
    expect(window.location.pathname).toBe("/searches/8");
    expect(screen.getByText("Result 8.bin")).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /#7 Session 7/ })).not.toBeInTheDocument();
  });

  it("clears stale results when the selected Search header returns 404", async () => {
    const { headerErrors } = mount();
    await screen.findByText("Result 7.bin");
    goTo("/downloads");

    headerErrors.set("7", new RestError("Search session is gone", 404, "NOT_FOUND"));
    goTo("/searches/7");
    expect(await screen.findByText("Search session is gone")).toHaveAttribute("role", "alert");
    expect(screen.queryByText("Result 7.bin")).not.toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /#7 Session 7/ })).not.toBeInTheDocument();

    goTo("/searches/8");
    expect(await screen.findByText("Result 8.bin")).toBeInTheDocument();
  });

  it("re-reads after a bulk clear while keeping a newly created Search selected", async () => {
    const { sessions, remove, acknowledge } = mount();
    await screen.findByText("Result 7.bin");

    sessionAction("Clear sessions");
    await waitFor(() => expect(remove).toHaveBeenCalledWith("searches?confirm=true"));
    sessions.clear();
    sessions.set("11", search("11"));
    sessions.set("10", search("10"));
    goTo("/searches/10");
    await screen.findByText("Result 10.bin");

    await act(async () => { acknowledge({ ok: true }); });
    await screen.findByText("Search sessions cleared");
    expect(window.location.pathname).toBe("/searches/10");
    expect(screen.getByText("Result 10.bin")).toBeInTheDocument();
    expect(await screen.findByRole("option", { name: /#11 Session 11/ })).toBeInTheDocument();
  });
});
