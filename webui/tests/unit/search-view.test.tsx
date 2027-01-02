import type { ComponentProps } from "preact";
import { useRef } from "preact/hooks";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { describe, expect, it, vi } from "vitest";

import { RestClient, RestError, type SearchItem, type CursorPage, type SearchResult } from "../../src/api";
import { useSearchDownloads } from "../../src/searchDownloads";
import { SearchView } from "../../src/views";
import { emptySearchLocalEvidence } from "../fixtures/searchLocalEvidence";

function TestSearchView(props: Omit<ComponentProps<typeof SearchView>, "pendingDownloads" | "queueDownload">) {
  const session = useRef(new AbortController());
  const downloads = useSearchDownloads();
  const signal = session.current.signal;
  return <SearchView {...props} pendingDownloads={downloads.pending}
    queueDownload={(key, create) => downloads.queue(key, signal, create)} />;
}

describe("SearchView", () => {
  it("distinguishes observed local exclusions from empty pages and preserves the transport outcome", () => {
    const item: SearchItem = {
      id: "7", query: "sample", status: "stopped", statusReason: "Stopped by operator", resultCount: 0
    };
    const view = (observed?: number, filtered?: number, count = 0, total = 0) => {
      const detail: SearchItem = { ...item, resultCount: count, progress: observed == null ? null : {
        phase: "stopped", unit: "servers", completedUnits: 1, totalUnits: 3,
        observedCandidates: observed, locallyFilteredCandidates: filtered
      } };
      return <TestSearchView
        searches={[item]} selectedSearch={detail} selectedSearchId={item.id}
        resultPage={{ data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false, total } }}
        resultCursor={null} sessionCursor={null} sessionNextCursor={null}
        selectSearchSessionsPage={() => {}} categories={[]} client={new RestClient()}
        run={async (operation) => { await operation(); }} selectSearch={() => {}}
        searchSort="sources" searchOrder="desc" selectSearchSort={() => {}} selectSearchPage={() => {}}
        onSearchCreated={() => {}} onSearchDeleted={() => {}} onSearchesCleared={() => {}} />;
    };
    const { rerender } = render(view(2, 2));
    expect(screen.getByText(/Local filters excluded all 2 candidate observations/)).toBeInTheDocument();
    expect(screen.getByText("Stopped by operator")).toBeInTheDocument();
    rerender(view(0, 0));
    expect(screen.getByText(/observed no candidate results/)).toBeInTheDocument();
    for (const current of [view(2, 2, 1), view(0, 0, 0, 3)]) {
      rerender(current);
      expect(screen.getByText(/This page is empty/)).toBeInTheDocument();
    }
    for (const current of [view(3, 1), view(2), view()]) {
      rerender(current);
      expect(screen.getByText("No results.")).toBeInTheDocument();
    }
  });

  it("preserves a valid destination and requires a new choice after a deletion races with queueing", async () => {
    const client = new RestClient();
    const submit = vi.spyOn(client, "postWithStatus")
      .mockRejectedValueOnce(new RestError("category does not match a configured category", 400, "INVALID_ARGUMENT"))
      .mockResolvedValueOnce({ data: { id: "80" }, status: 201 });
    const displayError = vi.fn();
    const search: SearchItem = { id: "7", query: "sample", status: "completed", resultCount: 1 };
    const props: ComponentProps<typeof TestSearchView> = {
      searches: [search], selectedSearch: search, selectedSearchId: search.id,
      resultPage: {
        data: [{ id: "11", hash: "1".repeat(32), displayName: "Sample.bin", sizeBytes: "1", rating: null,
          reportedSourceCounts: null, local: emptySearchLocalEvidence }],
        meta: { apiVersion: "v1", nextCursor: null, hasMore: false },
      },
      resultCursor: null, sessionCursor: null, sessionNextCursor: null,
      selectSearchSessionsPage: () => {}, categories: ["Videos"], client,
      run: async (operation) => {
        try { await operation(); } catch (error) { displayError(error); }
      },
      selectSearch: () => {}, searchSort: "sources", searchOrder: "desc", selectSearchSort: () => {},
      selectSearchPage: () => {}, onSearchCreated: () => {}, onSearchDeleted: () => {}, onSearchesCleared: () => {},
    };
    const { rerender } = render(<TestSearchView {...props} />);
    const destination = screen.getByRole("combobox", { name: "Download destination" });
    const download = screen.getByRole("button", { name: "Download" });
    const page = props.resultPage!;
    rerender(<TestSearchView {...props} resultPage={{ ...page, data: [{
      ...page.data[0], nameWarning: {
        reason: "conflicting-titles", distinctTitles: 3, reportingNetworks: 6,
        observationsReviewed: 32, truncated: true
      }
    }] }} />);
    expect(screen.getByText(/3 conflicting titles/)).toHaveTextContent("6 networks");
    expect(screen.getByText(/3 conflicting titles/)).toHaveTextContent("Sampled 32 observations");
    expect(download).toBeEnabled();
    rerender(<TestSearchView {...props} />);
    expect(screen.queryByText(/conflicting titles/)).toBeNull();
    fireEvent.input(destination, { target: { value: "Videos" } });
    rerender(<TestSearchView {...props} categories={["Videos", "Other"]} />);
    expect(destination).toHaveValue("Videos");
    fireEvent.click(download);
    await waitFor(() => expect(displayError).toHaveBeenCalledWith(expect.objectContaining({ status: 400 })));
    expect(destination).toHaveValue("Videos");

    rerender(<TestSearchView {...props} categories={["Other"]} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Choose a new download destination");
    expect(download).toBeDisabled();
    expect(screen.getByRole("button", { name: "Download this page" })).toBeDisabled();
    fireEvent.input(destination, { target: { value: "Other" } });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    fireEvent.click(download);
    await waitFor(() => expect(submit).toHaveBeenNthCalledWith(2, "searches/7/results/11/download", {
      intent: "started", category: "Other", redownload: false,
    }, expect.any(AbortSignal)));
  });

  it("submits distinct same-hash claims across reordering and retries an uncertain response", async () => {
    const client = new RestClient();
    let finishFirst!: (reply: { data: unknown; status: number }) => void;
    const first = new Promise<{ data: unknown; status: number }>((resolve) => { finishFirst = resolve; });
    const submit = vi.spyOn(client, "postWithStatus").mockReturnValueOnce(first)
      .mockRejectedValueOnce(new RestError("Conflicting content size", 409, "DOWNLOAD_CONFLICT"))
      .mockResolvedValueOnce({ data: { id: "81" }, status: 200 })
      .mockRejectedValueOnce(new RestError("Missing result", 404))
      .mockRejectedValueOnce(new RestError("Locally recorded", 409, "LOCAL_CONTENT_CHOICE_REQUIRED"))
      .mockRejectedValueOnce(new TypeError("Response lost"))
      .mockResolvedValueOnce({ data: { id: "82" }, status: 200 });
    const names = ["First", "Conflicting", "Existing", "Stale", "Local", "Uncertain", "Unselected"];
    const search: SearchItem = { id: "7", query: "sample", status: "completed", resultCount: names.length };
    const resultPage: CursorPage<SearchResult> = {
      data: names.map((name, index) => ({
        id: String(index + 11), hash: (index < 3 ? "1" : String(index)).repeat(32), displayName: name,
        sizeBytes: name === "Conflicting" ? "2" : "1", rating: null, reportedSourceCounts: null, local: emptySearchLocalEvidence
      })),
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
    };
    const props: ComponentProps<typeof TestSearchView> = {
      searches: [search], selectedSearch: search, selectedSearchId: search.id,
      resultPage, resultCursor: null, sessionCursor: null, sessionNextCursor: null,
      selectSearchSessionsPage: () => {}, categories: [], client,
      run: async (operation) => { await operation(); }, selectSearch: () => {},
      searchSort: "sources", searchOrder: "desc", selectSearchSort: () => {}, selectSearchPage: () => {},
      onSearchCreated: () => {}, onSearchDeleted: () => {}, onSearchesCleared: () => {}
    };
    const { rerender } = render(<TestSearchView {...props} />);
    for (const name of names.slice(0, -1)) {
      fireEvent.click(screen.getByRole("checkbox", { name: `Select ${name}` }));
    }
    fireEvent.click(screen.getByRole("checkbox", { name: "Queue paused" }));
    fireEvent.click(screen.getByRole("button", { name: "Download selected (6)" }));
    await waitFor(() => expect(submit).toHaveBeenCalledTimes(1));
    rerender(<TestSearchView {...props} resultPage={{ ...resultPage, data: [...resultPage.data].reverse() }} />);
    finishFirst({ data: { id: "81" }, status: 201 });
    await screen.findByText("1 of 6 queued");
    expect(submit.mock.calls.map(([path]) => path)).toEqual([
      "searches/7/results/11/download", "searches/7/results/12/download", "searches/7/results/13/download",
      "searches/7/results/14/download", "searches/7/results/15/download", "searches/7/results/16/download"
    ]);
    expect(submit.mock.calls.map(([, body]) => body)).toEqual(Array(6).fill({
      intent: "stopped", category: null, redownload: false
    }));
    expect(screen.getByText("First · Queued")).toBeInTheDocument();
    expect(screen.getByText("Conflicting · Conflicting content size")).toBeInTheDocument();
    expect(screen.getByText("Existing · Already in downloads")).toBeInTheDocument();
    expect(screen.getByText("Stale · Result no longer available")).toBeInTheDocument();
    expect(screen.getByText("Local · Already recorded locally")).toBeInTheDocument();
    expect(screen.getByText("Uncertain · Response lost")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Select Uncertain" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Select Conflicting" })).not.toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: "Download selected (1)" }));
    await screen.findByText("Uncertain · Already in downloads");
    expect(submit).toHaveBeenNthCalledWith(7, "searches/7/results/16/download", {
      intent: "stopped", category: null, redownload: false
    }, expect.any(AbortSignal));
  });

  it("confirms and retries an overrideable download conflict", async () => {
    const hash = "00112233445566778899aabbccddeeff";
    const client = new RestClient();
    const post = vi.spyOn(client, "postWithStatus")
      .mockRejectedValueOnce(new RestError("Choose whether to download again", 409, "LOCAL_CONTENT_CHOICE_REQUIRED", { availability: "unavailable" }))
      .mockResolvedValueOnce({ data: { id: "80" }, status: 201 });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const search: SearchItem = {
      id: "7",
      query: "linux",
      status: "completed",
      resultCount: 1,

    };
    const resultPage: CursorPage<SearchResult> = { data: [{ id: "11", hash, displayName: "Sample.bin", sizeBytes: "1",
      rating: null,
      reportedSourceCounts: null,
      local: { ...emptySearchLocalEvidence, inLibrary: true, lastCancellation: { downloadId: "3", cancelledAt: 100 } } }],
      meta: { apiVersion: "v1", nextCursor: "next", hasMore: true } };

    render(
      <TestSearchView
        searches={[search]}
        selectedSearch={search}
        resultPage={resultPage}
        resultCursor="current"
        sessionCursor={null}
        sessionNextCursor={null}
        selectSearchSessionsPage={() => {}}
        selectedSearchId="7"
        categories={[]}
        client={client}
        run={async (operation) => { await operation(); }}
        selectSearch={() => {}}
        searchSort="sources"
        searchOrder="desc"
        selectSearchSort={() => {}}
        selectSearchPage={() => {}}
        onSearchCreated={() => {}}
        onSearchDeleted={() => {}}
        onSearchesCleared={() => {}}
      />
    );

    expect(screen.getByText("Previously cancelled")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Download" }));

    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    expect(post).toHaveBeenNthCalledWith(1, `searches/7/results/11/download`, {
      intent: "started",
      category: null,
      redownload: false
    }, expect.any(AbortSignal));
    expect(post).toHaveBeenNthCalledWith(2, `searches/7/results/11/download`, {
      intent: "started",
      category: null,
      redownload: true
    }, expect.any(AbortSignal));
    expect(confirm).toHaveBeenCalledWith(
      "This content is already recorded locally. Download again? Existing library files will be preserved."
    );
    confirm.mockRestore();
  });

  it("takes row availability from refreshed local evidence after a download is removed elsewhere", async () => {
    const client = new RestClient();
    const submit = vi.spyOn(client, "postWithStatus")
      .mockResolvedValueOnce({ data: { id: "81" }, status: 201 })
      .mockResolvedValueOnce({ data: { id: "82" }, status: 201 });
    const run = vi.fn(async (operation: () => Promise<unknown>) => { await operation(); });
    const search: SearchItem = { id: "7", query: "sample", status: "completed", resultCount: 1 };
    const result: SearchResult = {
      id: "11", hash: "01".repeat(16), displayName: "Sample.bin", sizeBytes: "1",
      rating: null, reportedSourceCounts: null, local: emptySearchLocalEvidence
    };
    const resultPage = (local: SearchResult["local"]): CursorPage<SearchResult> => ({
      data: [{ ...result, local }], meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
    });
    const props: ComponentProps<typeof TestSearchView> = {
      searches: [search], selectedSearch: search, selectedSearchId: search.id,
      resultPage: resultPage(result.local), resultCursor: null, sessionCursor: null, sessionNextCursor: null,
      selectSearchSessionsPage: () => {}, categories: [], client, run, selectSearch: () => {},
      searchSort: "sources", searchOrder: "desc", selectSearchSort: () => {}, selectSearchPage: () => {},
      onSearchCreated: () => {}, onSearchDeleted: () => {}, onSearchesCleared: () => {}
    };
    const { rerender } = render(<TestSearchView {...props} />);
    fireEvent.click(screen.getByRole("button", { name: /^Download$/ }));
    await waitFor(() => expect(submit).toHaveBeenCalledTimes(1));
    expect(run).toHaveBeenCalledWith(expect.any(Function), "Download request accepted");

    rerender(<TestSearchView {...props}
      resultPage={resultPage({ ...result.local, inLibrary: true, downloadId: "81" })} />);
    expect(screen.getByText("In downloads")).toBeVisible();
    expect(screen.queryByRole("button", { name: /^Download$/ })).not.toBeInTheDocument();

    rerender(<TestSearchView {...props} resultPage={resultPage({
      ...result.local, inLibrary: true, lastCancellation: { downloadId: "81", cancelledAt: 100 }
    })} />);
    expect(screen.getByText("Previously cancelled")).toBeVisible();
    expect(screen.queryByText("In downloads")).not.toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: /^Download$/ }));
    expect(submit.mock.calls.map(([path]) => path)).toEqual([
      "searches/7/results/11/download", "searches/7/results/11/download"
    ]);
  });

  it("uses result cursors while distinguishing unreported sizes and ratings from zero", () => {
    const selectSearchPage = vi.fn();
    const search: SearchItem = {
      id: "7",
      query: "linux",
      status: "completed",
      resultCount: 250,

    };
    const resultPage: CursorPage<SearchResult> = { data: [
        { id: "11", hash: "00112233445566778899aabbccddeeff", displayName: "Result 101.bin", sizeBytes: null,
          rating: null, fileType: "doc", reportedSourceCounts: { completeSources: 1, partialSources: 1 }, local: emptySearchLocalEvidence },
        { id: "12", hash: "ffeeddccbbaa99887766554433221100", displayName: "Result 102.bin", sizeBytes: "0",
          rating: 0, fileType: "doc", reportedSourceCounts: { completeSources: 1, partialSources: 1 }, local: emptySearchLocalEvidence }
      ], meta: { apiVersion: "v1", nextCursor: "next", hasMore: true } };

    render(
      <TestSearchView
        searches={[search]}
        selectedSearch={search}
        resultPage={resultPage}
        resultCursor="current"
        sessionCursor={null}
        sessionNextCursor={null}
        selectSearchSessionsPage={() => {}}
        selectedSearchId="7"
        categories={[]}
        client={new RestClient()}
        run={async () => {}}
        selectSearch={() => {}}
        searchSort="sources"
        searchOrder="desc"
        selectSearchSort={() => {}}
        selectSearchPage={selectSearchPage}
        onSearchCreated={() => {}}
        onSearchDeleted={() => {}}
        onSearchesCleared={() => {}}
      />
    );

    expect(screen.getByText("2 results on this page · 250 collected")).toBeInTheDocument();
    for (const button of screen.getAllByRole("button", { name: "Download" })) {
      expect(button).toBeEnabled();
    }

    expect(screen.getByText("Unknown")).toBeInTheDocument();
    expect(screen.getByText("0 B")).toBeInTheDocument();
    expect(within(screen.getByRole("row", { name: /Result 101\.bin/ })).getByText("—")).toBeVisible();
    expect(within(screen.getByRole("row", { name: /Result 102\.bin/ })).getByText("0/5")).toBeVisible();
    fireEvent.click(within(screen.getByRole("group", { name: "Search result pages" })).getByRole("button", { name: "First page" }));
    fireEvent.click(within(screen.getByRole("group", { name: "Search result pages" })).getByRole("button", { name: "Next page" }));

    expect(selectSearchPage).toHaveBeenNthCalledWith(1, null);
    expect(selectSearchPage).toHaveBeenNthCalledWith(2, "next");
  });

  it("offers the first page after the current result cursor is rejected", () => {
    const selectSearchPage = vi.fn();
    const search: SearchItem = { id: "7", query: "sample", status: "completed", resultCount: 2 };
    render(<TestSearchView searches={[search]} selectedSearch={search} selectedSearchId={search.id}
      resultPage={null} resultCursor="expired" readError="Search results cursor expired."
      sessionCursor={null} sessionNextCursor={null} selectSearchSessionsPage={() => {}}
      categories={[]} client={new RestClient()} run={async () => {}} selectSearch={() => {}}
      searchSort="sources" searchOrder="desc" selectSearchSort={() => {}} selectSearchPage={selectSearchPage}
      onSearchCreated={() => {}} onSearchDeleted={() => {}} onSearchesCleared={() => {}} />);

    expect(screen.getByRole("alert")).toHaveTextContent("Search results cursor expired.");
    const pages = within(screen.getByRole("group", { name: "Search result pages" }));
    expect(pages.getByRole("button", { name: "Next page" })).toBeDisabled();
    fireEvent.click(pages.getByRole("button", { name: "First page" }));
    expect(selectSearchPage).toHaveBeenCalledWith(null);
  });

  it("explains incomplete server coverage without hiding retained results", () => {
    const search: SearchItem = {
      id: "7", query: "sample", status: "completed", resolvedMethod: "global", resultCount: 1
    };
    const page: CursorPage<SearchResult> = {
      data: [{ id: "11", hash: "11".repeat(16), displayName: "Found.bin", sizeBytes: "4096",
        rating: null, reportedSourceCounts: null, local: emptySearchLocalEvidence }],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
    };
    const client = new RestClient();
    const scenario = (statusReason: string | null) => {
      const item = { ...search, statusReason };
      return <TestSearchView searches={[item]} selectedSearch={item} selectedSearchId={item.id}
        resultPage={page} resultCursor={null} sessionCursor={null} sessionNextCursor={null}
        selectSearchSessionsPage={vi.fn()} categories={[]} client={client} run={async () => {}}
        selectSearch={vi.fn()} searchSort="sources" searchOrder="desc" selectSearchSort={vi.fn()}
        selectSearchPage={vi.fn()} onSearchCreated={vi.fn()} onSearchDeleted={vi.fn()} onSearchesCleared={vi.fn()} />;
    };
    const view = render(scenario("server-continuation-timeout"));
    expect(screen.getByText(/The next page timed out/)).toBeVisible();
    expect(screen.getByText("server-continuation-timeout")).toBeInTheDocument();
    expect(screen.getByText("Found.bin")).toBeVisible();
    view.rerender(scenario("server-page-limit"));
    expect(screen.getByText(/more than six pages/)).toBeVisible();
    expect(screen.getByText("Found.bin")).toBeVisible();
    view.rerender(scenario("server-timeout"));
    expect(screen.getByText(/did not answer the search/)).toBeVisible();
    view.rerender(scenario("server-continuation-timeout+global-udp-dispatch-failed"));
    expect(screen.getByText(/The next page timed out.*could not send any UDP requests/)).toBeVisible();
    expect(screen.getByText("Found.bin")).toBeVisible();
    view.rerender(scenario("global-udp-partial-dispatch+global-udp-receive-interrupted"));
    expect(screen.getByText(/some eligible servers.*stopped receiving UDP replies early/)).toBeVisible();
    view.rerender(scenario("global-udp-no-destinations"));
    expect(screen.getByText(/No other servers were eligible/)).toBeVisible();
    view.rerender(scenario(null));
    expect(screen.queryByText(/No other servers were eligible/)).toBeNull();
    expect(screen.queryByText(/Partial server results|did not answer the search/)).toBeNull();
    expect(screen.getByText("Found.bin")).toBeVisible();
  });

  it("presents search provenance and manages result ordering and sessions", async () => {
    const client = new RestClient();
    const deleteRequest = vi.spyOn(client, "delete").mockResolvedValue({});
    const selectSearchSort = vi.fn();
    const onSearchDeleted = vi.fn();
    const onSearchesCleared = vi.fn();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const search: SearchItem = {
      id: "9",
      query: "sample",
      requestedMethod: "automatic",
      resolvedMethod: "global",
      type: "audio",
      status: "error",
      statusReason: "network-search-failed",
      progress: {
        phase: "failed",
        completedUnits: 4,
        totalUnits: 10,
        unit: "servers"
      },
      resultCount: 1,
      criteria: {
        extension: "flac",
        minAvailability: 4,
        minCompleteSources: 2,
        codec: "flac",
        artist: "Example Artist"
      },

    };
    const resultPage: CursorPage<SearchResult> = { data: [{
        id: "13",
        hash: "00112233445566778899aabbccddeeff",
        displayName: "Primary.flac",
        sizeBytes: "4096",
        local: { ...emptySearchLocalEvidence, inLibrary: true, onDisk: true, shared: true, downloadId: "8",
          lastCompletedAt: 200, lastCancellation: { downloadId: "3", cancelledAt: 100 } },
        sources: 12,
        completeSources: 5,
        reportedSourceCounts: { completeSources: 2, partialSources: 3 },
        rating: 4,
        aichHash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        complete: true,
        directory: "Curated Audio",
        fileType: "audio",
        media: {
          artist: "Example Artist",
          album: "Example Album",
          title: "Example Title",
          lengthSeconds: 321,
          bitrateKbps: 192,
          codec: "FLAC"
        },

      }], meta: { apiVersion: "v1", nextCursor: "next", hasMore: true } };

    render(
      <TestSearchView
        searches={[search]}
        selectedSearch={search}
        resultPage={resultPage}
        resultCursor="current"
        sessionCursor={null}
        sessionNextCursor={null}
        selectSearchSessionsPage={() => {}}
        selectedSearchId="9"
        categories={[]}
        client={client}
        run={async (operation) => { await operation(); }}
        selectSearch={() => {}}
        searchSort="sources"
        searchOrder="desc"
        selectSearchSort={selectSearchSort}
        selectSearchPage={() => {}}
        onSearchCreated={() => {}}
        onSearchDeleted={onSearchDeleted}
        onSearchesCleared={onSearchesCleared}
      />
    );

    expect(screen.getByText("network-search-failed")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
    expect(screen.getByText("4 / 10 servers")).toBeInTheDocument();
    expect(screen.getByText("Extension: .flac")).toBeInTheDocument();
    expect(screen.getByText("Minimum complete: 2")).toBeInTheDocument();
    expect(screen.getByText("Complete file")).toBeInTheDocument();
    for (const label of ["On disk", "Shared", "In downloads", "Previously completed"]) {
      expect(screen.getByText(label)).toBeVisible();
    }
    expect(screen.queryByText("Previously cancelled")).not.toBeInTheDocument();
    expect(screen.getByText("AICH: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show result details" })).toBeInTheDocument();
    expect(screen.getByText("Folder: Curated Audio")).toBeInTheDocument();
    expect(screen.getByText("Title: Example Title · Artist: Example Artist · Album: Example Album · 5:21 · 192 kbps · Codec: FLAC")).toBeInTheDocument();
    expect(screen.getByText("2 seeds, 3 peers")).toBeInTheDocument();
    expect(screen.getByText("2 / 3")).toBeVisible();
    expect(screen.getByText("4/5")).toBeInTheDocument();
    expect(screen.getAllByText("00112233445566778899aabbccddeeff").length).toBeGreaterThan(0);

    fireEvent.input(screen.getByRole("combobox", { name: "Sort search results" }), {
      target: { value: "bitrateKbps:desc" }
    });
    expect(selectSearchSort).toHaveBeenCalledWith("bitrateKbps", "desc");

    const sessionActions = screen.getByText("Session actions", { exact: true });
    expect(sessionActions.closest("details")).not.toHaveAttribute("open");
    fireEvent.click(sessionActions);
    fireEvent.click(screen.getByRole("button", { name: "Delete session" }));
    await waitFor(() => expect(deleteRequest).toHaveBeenCalledWith("searches/9"));
    expect(onSearchDeleted).toHaveBeenCalledWith("9");

    fireEvent.click(screen.getByRole("button", { name: "Clear sessions" }));
    await waitFor(() => expect(deleteRequest).toHaveBeenCalledWith("searches?confirm=true"));
    expect(onSearchesCleared).toHaveBeenCalled();
    expect(confirm).toHaveBeenCalledTimes(2);
    confirm.mockRestore();
  });
});


describe("SearchView collection control", () => {
  it("stops active collection and keeps retained results visible", async () => {
    const client = new RestClient();
    const post = vi.spyOn(client, "post").mockResolvedValue(undefined);
    const onDeleted = vi.fn();
    const search: SearchItem = { id:"9007199254740993",query:"sample",status:"running",resultCount:1 };
    const page: CursorPage<SearchResult> = {data:[{id:"11",hash:"11".repeat(16),displayName:"Sample.bin",sizeBytes:"4096",rating:null,reportedSourceCounts:null,local:emptySearchLocalEvidence}],meta:{apiVersion:"v1",nextCursor:null,hasMore:false}};
    const props = {
      searches:[search],selectedSearch:search,selectedSearchId:search.id,
      resultPage:page,resultCursor:null,sessionCursor:null,sessionNextCursor:null,
      selectSearchSessionsPage:vi.fn(),categories:[],client,
      run:async (operation:()=>Promise<unknown>)=>{await operation();},selectSearch:vi.fn(),
      searchSort:"sources",searchOrder:"desc",selectSearchSort:vi.fn(),selectSearchPage:vi.fn(),
      onSearchCreated:vi.fn(),onSearchDeleted:onDeleted,onSearchesCleared:vi.fn()
    };
    const view=render(<TestSearchView {...props} />);
    fireEvent.click(screen.getByRole("button",{name:"Stop search"}));
    await waitFor(()=>expect(post).toHaveBeenCalledWith(`searches/${search.id}/stop`));
    expect(onDeleted).not.toHaveBeenCalled();
    expect(screen.getByText("Sample.bin")).toBeTruthy();
    const stopped: SearchItem = {...search,status:"stopped"};
    view.rerender(<TestSearchView {...props} searches={[stopped]} selectedSearch={stopped} />);
    expect(screen.queryByRole("button", { name: "Stop search" })).not.toBeInTheDocument();
    expect(screen.getByText("Sample.bin")).toBeTruthy();
  });
});


describe("SearchView linked creation", () => {
  it("keeps a complete-source minimum until the user clears it for Kad", async () => {
    const client = new RestClient();
    const run = vi.fn();
    render(<TestSearchView searches={[]} selectedSearch={null}
      resultPage={null} resultCursor={null} sessionCursor={null} sessionNextCursor={null}
      selectSearchSessionsPage={vi.fn()} categories={[]} client={client}
      run={run} selectSearch={vi.fn()} searchSort="sources" searchOrder="desc"
      selectSearchSort={vi.fn()} selectSearchPage={vi.fn()} onSearchCreated={vi.fn()}
      onSearchDeleted={vi.fn()} onSearchesCleared={vi.fn()} />);
    const query = screen.getByPlaceholderText("Search query");
    const method = screen.getByLabelText("Search method");
    const minimum = screen.getByPlaceholderText("Minimum complete sources");
    fireEvent.input(query, { target: { value: "sample" } });
    fireEvent.input(minimum, { target: { value: "1" } });
    expect(screen.getByText(/Automatic search will use eD2K servers/)).toBeVisible();
    fireEvent.input(method, { target: { value: "kad" } });
    expect(minimum).toBeDisabled();
    expect(minimum).toHaveValue(1);
    expect(screen.getByText(/Kad does not report complete sources/)).toBeVisible();
    fireEvent.submit(query.closest("form")!);
    expect(run).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Clear minimum" }));
    expect(minimum).toHaveValue(null);
    expect(screen.getByRole("button", { name: "Start" })).toBeEnabled();
    fireEvent.submit(query.closest("form")!);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("prefills editable criteria and posts an exact parent ID through normal creation", async () => {
    const client=new RestClient();
    const search: SearchItem={id:"9007199254740993",query:"Parent query",requestedMethod:"server",type:"audio",status:"stopped",resultCount:12,
      criteria:{extension:"flac",minSizeBytes:"9007199254740993",maxSizeBytes:"18446744073709551615",minBitrateKbps:192,artist:"Sample Artist"}};
    const created: SearchItem={id:"9007199254740994",parentSearchId:search.id,query:"Edited query",status:"queued",resultCount:0};
    const post=vi.spyOn(client,"post").mockResolvedValue(created);
    const onCreated=vi.fn();
    render(<TestSearchView searches={[]} selectedSearch={search} selectedSearchId={search.id}
      resultPage={null} resultCursor={null} sessionCursor={null} sessionNextCursor={null}
      selectSearchSessionsPage={()=>{}} categories={[]} client={client}
      run={async operation=>{await operation();}} selectSearch={()=>{}}
      searchSort="sources" searchOrder="desc" selectSearchSort={()=>{}} selectSearchPage={()=>{}}
      onSearchCreated={onCreated} onSearchDeleted={()=>{}} onSearchesCleared={()=>{}} />);
    expect(screen.getByRole("option",{name: new RegExp(search.id)})).toBeTruthy();
    fireEvent.click(screen.getByText("Session actions", { exact: true }));
    fireEvent.click(screen.getByRole("button",{name:"Use criteria for new search"}));
    expect(screen.getByRole("group", { name: "Advanced search filters" })).toBeVisible();
    const input=screen.getByPlaceholderText("Search query") as HTMLInputElement;
    expect(input.value).toBe("Parent query");
    fireEvent.input(input,{target:{value:"Edited query"}});
    fireEvent.submit(input.closest("form")!);
    await waitFor(()=>expect(post).toHaveBeenCalledWith("searches",expect.objectContaining({
      query:"Edited query",parentSearchId:"9007199254740993",method:"server",type:"audio",
      extension:"flac",minSizeBytes:"9007199254740993",maxSizeBytes:"18446744073709551615",minBitrateKbps:192,artist:"Sample Artist"
    })));
    expect(onCreated).toHaveBeenCalledWith(created);
    await waitFor(()=>expect(screen.queryByText(`New search linked to #${search.id}`)).toBeNull());
  });
});
