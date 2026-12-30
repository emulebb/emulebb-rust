import { fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RestClient, RestError, type DownloadDetail, type DownloadSummary } from "../../src/api";
import { DownloadsView, FriendsView } from "../../src/views";

afterEach(() => {
  window.history.replaceState(null, "", "/");
  window.localStorage.removeItem("emulebb.download.columns");
});

it("reads and filters an offline peer's stored browse before queueing a file", async () => {
  const client = new RestClient();
  const hash = "11".repeat(16);
  const peer = { id: "3", userHash: hash, endpoint: "192.0.2.20:4662", friendName: null,
    connected: false, browseAvailable: false, lastSeenAt: 100, lastAttemptAt: 150,
    lastAttemptStatus: "timeout", lastSuccessfulAt: 120 };
  const file = {
    fileHash: hash, displayName: "Canary.bin", sizeBytes: 12, directory: "Samples",
    peerMetadata: { rating: 4, artist: "Écho", lengthSeconds: 61, bitrateKbps: 320 },
  };
  const get = vi.spyOn(client, "get").mockResolvedValue({ files: [file], total: 1, offset: 0, savedAt: 120 });
  const getPage = vi.spyOn(client, "getPage").mockImplementation(async (path) => {
    const continued = path.includes("cursor=");
    return {
      data: [continued ? { ...peer, id: "2", endpoint: "192.0.2.21:4662" } : peer],
      meta: { apiVersion: "v1", nextCursor: continued ? null : "next-page", hasMore: !continued },
    };
  });
  const post = vi.spyOn(client, "post").mockResolvedValue({});
  render(<FriendsView client={client} friends={[]} run={async (operation) => { await operation(); }} />);
  await screen.findByRole("row", { name: /192\.0\.2\.20:4662/ });
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("row", { name: /192\.0\.2\.21:4662/ });
  expect(getPage).toHaveBeenLastCalledWith("peers?limit=50&cursor=next-page", expect.any(AbortSignal));
  fireEvent.click(screen.getByRole("button", { name: "Previous" }));
  await screen.findByRole("row", { name: /192\.0\.2\.20:4662/ });
  expect(getPage).toHaveBeenLastCalledWith("peers?limit=50", expect.any(AbortSignal));
  fireEvent.click(await screen.findByRole("button", { name: "View saved files" }));
  expect(await screen.findByText("Canary.bin")).toBeVisible();
  expect(screen.getByText("Reported by peer")).toBeVisible();
  expect(screen.getByText("Rated 4/5 · Artist: Écho · 1:01 · 320 kbps")).toBeVisible();
  expect(post).not.toHaveBeenCalled();
  fireEvent.input(screen.getByRole("textbox", { name: "Filter shared files" }), { target: { value: "canary" } });
  await waitFor(() => expect(get).toHaveBeenLastCalledWith("peers/3/browse-snapshot?offset=0&limit=100&filter=canary", expect.any(AbortSignal)));
  expect(get.mock.calls[0][1]?.aborted).toBe(true);
  expect(get.mock.calls.at(-1)?.[1]?.aborted).toBe(false);
  fireEvent.click(screen.getByRole("checkbox", { name: "Select Canary.bin" }));
  fireEvent.click(screen.getByRole("button", { name: "Queue selected (1)" }));
  await waitFor(() => expect(post).toHaveBeenCalledWith("downloads", {
    source: { type: "content", hash, name: "Canary.bin", sizeBytes: 12 },
    intent: "started", redownload: false,
  }));
});

describe("DownloadsView", () => {
  it("keeps an optional technical column across visits", async () => {
    const client = new RestClient();
    const download = job("1", "Sample.bin");
    vi.spyOn(client, "getPage").mockResolvedValue({
      data: [download],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false },
    });
    const view = <DownloadsView categories={[]} client={client} refreshGeneration={0} run={async (operation) => { await operation(); }} />;
    const first = render(view);
    expect(await screen.findByRole("columnheader", { name: "Size" })).toBeInTheDocument();
    fireEvent.click(screen.getByText("Columns"));
    fireEvent.click(screen.getByRole("checkbox", { name: "File hash" }));
    expect(await screen.findByRole("columnheader", { name: "File hash" })).toBeVisible();
    expect(await screen.findByText(download.hash)).toBeVisible();
    first.unmount();
    render(view);
    expect(await screen.findByRole("columnheader", { name: "File hash" })).toBeVisible();
  });

  it("uses job URLs and respects the route selection", async () => {
    const client = new RestClient();
    const download = job("1", "Sample.bin");
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("downloads?") ? [download] : [],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false },
    }));
    const get = vi.spyOn(client, "get").mockResolvedValue({
      ...download, payloadVerified: false, failure: null,
      delivery: { path: null, displayPath: null, state: "pending", ownership: "none" },
    });
    const select = vi.fn();
    const view = (id?: string) => <DownloadsView categories={[]} client={client} refreshGeneration={0}
      run={async (operation) => { await operation(); }} downloadId={id} onSelectDownload={select} />;
    const mounted = render(view());
    const link = await screen.findByRole("link", { name: "Sample.bin" });
    expect(link).toHaveAttribute("href", "/downloads/1");
    fireEvent.click(link);
    expect(select).toHaveBeenCalledWith("1");
    expect(get).not.toHaveBeenCalled();
    mounted.rerender(view("1"));
    await waitFor(() => expect(get).toHaveBeenCalledWith("downloads/1", expect.any(AbortSignal)));
    expect(screen.getByRole("heading", { name: "Download details" })).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "Back to downloads" }));
    expect(select).toHaveBeenLastCalledWith(null);
    mounted.rerender(view());
    expect(screen.queryByRole("heading", { name: "Download details" })).not.toBeInTheDocument();
  });

  it("distinguishes unknown source counts from an observed zero", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({
      data: [job("1", "Unknown.bin"), { ...job("2", "Empty.bin"),
        observedSourceCounts: { completeSources: 0, partialSources: 0 } }],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false },
    });
    render(<DownloadsView categories={[]} client={client} refreshGeneration={0} run={async (operation) => { await operation(); }} />);
    expect(await screen.findByText("Unknown source counts")).toBeInTheDocument();
    expect(screen.getByText("0 seeds, 0 peers")).toBeInTheDocument();
    expect(screen.getByText("0 / 0")).toBeVisible();
  });

  it("browses a remembered direct source without an active transfer session", async () => {
    const client = new RestClient();
    const download: DownloadSummary = { ...job("1", "Sample.bin"), state: "stopped", intent: "stopped", waitingReason: null };
    const detail: DownloadDetail = {
      ...download, waitingDetail: null, deliveryRetry: null, payloadVerified: false, failure: null,
      delivery: { path: null, displayPath: null, state: "pending", ownership: "none" },
    };
    const sources = [
      { id: "7", userName: "Direct source", downloadState: "remembered", port: 4662, lowId: false, viewSharedFiles: false },
      { id: "8", userName: "LowID source", downloadState: "remembered", port: 4662, lowId: true, viewSharedFiles: false },
    ];
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("downloads?") ? [download] : sources,
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false },
    }));
    vi.spyOn(client, "get").mockImplementation(async (path) => path === "downloads/1" ? detail : {
      status: "complete", browseId: "7", total: 1, offset: 0,
      files: [{ displayName: "Canary.bin", sizeBytes: 8, fileHash: download.hash, directory: null }],
    });
    const post = vi.spyOn(client, "post").mockResolvedValue({ ok: true, alreadyPending: false, browseId: "7" });
    render(<DownloadsView categories={[]} client={client} refreshGeneration={0} run={async (operation) => { await operation(); }} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sample.bin" }));
    const disclosure = screen.getByText("Sources").closest("details")!;
    disclosure.open = true;
    fireEvent(disclosure, new Event("toggle"));

    const direct = await screen.findByRole("row", { name: /Direct source/ });
    const lowId = screen.getByRole("row", { name: /LowID source/ });
    expect(within(lowId).getByRole("button", { name: "Shared-file browsing unavailable" })).toBeDisabled();
    fireEvent.click(within(direct).getByRole("button", { name: "Browse shared files" }));
    expect(await screen.findByText("Canary.bin")).toBeVisible();
    expect(screen.queryByText("Reported by peer")).not.toBeInTheDocument();
    expect(post).toHaveBeenCalledWith("downloads/1/sources/7/operations/browse");
  });

  it.each([
    ["network", "Waiting for network"],
    ["sources", "Waiting for useful sources"],
    ["resources", "Waiting for resources"],
  ] as const)("shows the %s waiting reason from the canonical row", async (waitingReason, label) => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ ...job("1", "Sample.bin"), state: "queued", waitingReason }], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    render(<DownloadsView categories={[]} client={client} run={async (operation) => { await operation(); }} refreshGeneration={0} />);
    expect(await screen.findByText(label)).toBeVisible();
  });

  it.each(["manual", "automatic"] as const)("offers delivery controls for %s recovery", async (mode) => {
    const client = new RestClient();
    const generation = "9007199254740993";
    const detail: DownloadDetail = {
      ...job("1", "Sample.bin"), state: mode === "manual" ? "failed" : "delivering", waitingReason: null, waitingDetail: null,
      payloadVerified: true, delivery: { path: null, displayPath: null, state: "pending", ownership: "none" },
      deliveryRetry: mode === "manual" ? { mode, generation } : { mode },
      failure: mode === "manual" ? { code: "DELIVERY_FAILED", message: "Destination unavailable", failedAt: 1 } : null,
    };
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [detail], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    vi.spyOn(client, "get").mockImplementation(async () => detail);
    const post = vi.spyOn(client, "post").mockResolvedValue([{ id: "1", status: "accepted", httpStatus: 202 }]);
    render(<DownloadsView categories={[]} client={client} run={async (operation) => { await operation(); }} refreshGeneration={0} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sample.bin" }));
    if (mode === "manual") {
      expect(await screen.findByText("Destination unavailable")).toBeVisible();
      fireEvent.click(screen.getByRole("button", { name: "Retry delivery" }));
      await waitFor(() => expect(post).toHaveBeenCalledOnce());
      expect(post).toHaveBeenCalledWith("downloads/start", { retryDelivery: { id: "1", generation } });
    } else {
      expect(await screen.findByText("The daemon will retry automatically.")).toBeVisible();
      expect(screen.queryByRole("button", { name: "Retry delivery" })).toBeNull();
      expect(post).not.toHaveBeenCalled();
    }
  });

  it.each([
    ["storage-unavailable", 1800000000, "Download storage or free space is unavailable."],
    ["scheduler-capacity", null, "Ready to run when a download slot is free."],
  ] as const)("explains %s only in the selected job detail", async (code, nextEligibleAt, explanation) => {
    const client = new RestClient();
    const download: DownloadSummary = { ...job("1", "Sample.bin"), state: "queued", waitingReason: "resources" };
    const detail: DownloadDetail = {
      ...download, deliveryRetry: null, waitingDetail: { code, nextEligibleAt }, payloadVerified: false, failure: null,
      delivery: { path: null, displayPath: null, state: "pending", ownership: "none" },
    };
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [download], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    vi.spyOn(client, "get").mockImplementation(async () => detail);
    render(<DownloadsView categories={[]} client={client} run={async (operation) => { await operation(); }} refreshGeneration={0} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sample.bin" }));
    expect(await screen.findByText(explanation)).toBeVisible();
    if (nextEligibleAt === null) expect(screen.queryByText("Earliest retry")).toBeNull();
    else expect(screen.getByText(new Date(nextEligibleAt * 1000).toLocaleString())).toBeVisible();
  });

  it("replaces the current page and preserves its cursor on refresh", async () => {
    const client = new RestClient();
    const getPage = vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: [job(path.includes("cursor=") ? "1" : "2", path.includes("cursor=") ? "Second page.bin" : "First page.bin")],
      meta: { apiVersion: "2.0.0", nextCursor: path.includes("cursor=") ? null : "opaque-cursor", hasMore: !path.includes("cursor=") },
    }));
    const props = { categories: [], client, run: async (operation: () => Promise<unknown>) => { await operation(); } };
    const { rerender } = render(<DownloadsView {...props} refreshGeneration={0} />);
    await screen.findByRole("button", { name: "First page.bin" });
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByRole("button", { name: "Second page.bin" });
    expect(screen.queryByRole("button", { name: "First page.bin" })).not.toBeInTheDocument();
    expect(getPage).toHaveBeenLastCalledWith("downloads?view=all&limit=100&cursor=opaque-cursor", expect.any(AbortSignal));
    rerender(<DownloadsView {...props} refreshGeneration={1} />);
    await waitFor(() => expect(getPage).toHaveBeenCalledTimes(3));
    expect(getPage).toHaveBeenLastCalledWith("downloads?view=all&limit=100&cursor=opaque-cursor", expect.any(AbortSignal));
    fireEvent.input(screen.getByRole("combobox", { name: "Download view" }), { target: { value: "completed" } });
    await waitFor(() => expect(getPage).toHaveBeenLastCalledWith("downloads?view=completed&limit=100", expect.any(AbortSignal)));
  });

  it("drops a deleted category and its cursor after refresh without reusing the old filter", async () => {
    const client = new RestClient();
    const getPage = vi.spyOn(client, "getPage").mockImplementation(async (path) => {
      const query = new URLSearchParams(path.split("?")[1]);
      const category = query.get("category");
      const cursor = query.get("cursor");
      return {
        data: [job("1", category ? `${category} ${cursor ? "second" : "first"} page.bin` : "All downloads.bin")],
        meta: { apiVersion: "v1", nextCursor: category && !cursor ? "category-cursor" : null, hasMore: Boolean(category && !cursor) },
      };
    });
    const props = { client, run: async (operation: () => Promise<unknown>) => { await operation(); } };
    const view = (categories: string[], generation: number) => <DownloadsView {...props} categories={categories} refreshGeneration={generation} />;
    const { rerender } = render(view(["Videos"], 0));
    const filter = screen.getByRole("combobox", { name: "Download category" });
    fireEvent.input(filter, { target: { value: "Videos" } });
    await screen.findByRole("button", { name: "Videos first page.bin" });
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByRole("button", { name: "Videos second page.bin" });

    rerender(view(["Videos", "Other"], 1));
    expect(filter).toHaveValue("Videos");
    expect(getPage).toHaveBeenLastCalledWith("downloads?view=all&limit=100&category=Videos&cursor=category-cursor", expect.any(AbortSignal));
    getPage.mockClear();
    rerender(view(["Other"], 2));
    await screen.findByRole("button", { name: "All downloads.bin" });
    expect(filter).toHaveValue("");
    expect(getPage.mock.calls.map(([path]) => path)).toEqual(["downloads?view=all&limit=100"]);
  });

  it("selects distinct same-hash jobs by ID and ignores a late detail from the previous selection", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("downloads?") ? [job("1", "First copy.bin"), job("2", "Second copy.bin")] : [],
      meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false },
    }));
    let first!: (value: unknown) => void;
    let second!: (value: unknown) => void;
    const get = vi.spyOn(client, "get").mockReturnValueOnce(new Promise((resolve) => { first = resolve; }))
      .mockReturnValueOnce(new Promise((resolve) => { second = resolve; }));
    render(<DownloadsView categories={[]} client={client} refreshGeneration={0} run={async (operation) => { await operation(); }} />);
    fireEvent.click(await screen.findByRole("button", { name: "First copy.bin" }));
    await waitFor(() => expect(get).toHaveBeenLastCalledWith("downloads/1", expect.any(AbortSignal)));
    fireEvent.click(screen.getByRole("button", { name: "Second copy.bin" }));
    await waitFor(() => expect(get).toHaveBeenLastCalledWith("downloads/2", expect.any(AbortSignal)));
    const displayPath = String.raw`/downloads/incoming-\xFF/Sample.bin`;
    second({ ...job("2", "Current detail.bin"), payloadVerified: true, delivery: { path: null, displayPath, state: "delivered", ownership: "owned" }, failure: null });
    await screen.findByText("Current detail.bin", { selector: ".section-title span" });
    expect(screen.getByText(displayPath)).toBeVisible();
    first({ ...job("1", "Stale detail.bin"), payloadVerified: false, delivery: { path: null, displayPath: null, state: "pending", ownership: "none" }, failure: null });
    await waitFor(() => expect(screen.queryByText("Stale detail.bin")).not.toBeInTheDocument());
    expect(screen.getByText("Current detail.bin", { selector: ".section-title span" })).toBeVisible();
  });

  it("keeps selected details visible while an overlapping refresh recovers from failure", async () => {
    const client = new RestClient();
    const download = job("1", "Sample.bin");
    const detail = { ...download, name: "Loaded detail.bin", payloadVerified: false, delivery: { path: null, displayPath: null, state: "pending", ownership: "none" }, failure: null };
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("downloads?") ? [download] : [],
      meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false },
    }));
    let fail!: (reason: Error) => void;
    let finish!: (value: unknown) => void;
    const get = vi.spyOn(client, "get").mockResolvedValueOnce(detail)
      .mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }))
      .mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
    const props = { categories: [], client, run: async (operation: () => Promise<unknown>) => { await operation(); } };
    const { rerender } = render(<DownloadsView {...props} refreshGeneration={0} />);
    fireEvent.click(await screen.findByRole("button", { name: "Sample.bin" }));
    await screen.findByText("Loaded detail.bin", { selector: ".section-title span" });
    rerender(<DownloadsView {...props} refreshGeneration={1} />);
    rerender(<DownloadsView {...props} refreshGeneration={2} />);
    expect(get).toHaveBeenCalledTimes(2);
    expect(screen.getByText("Loaded detail.bin", { selector: ".section-title span" })).toBeVisible();
    fail(new Error("Temporary detail failure"));
    expect(await screen.findByText(/Temporary detail failure/)).toBeVisible();
    expect(get).toHaveBeenCalledTimes(3);
    expect(screen.getByText("Loaded detail.bin", { selector: ".section-title span" })).toBeVisible();
    finish({ ...detail, name: "Updated detail.bin" });
    await screen.findByText("Updated detail.bin", { selector: ".section-title span" });
    expect(screen.queryByText(/Temporary detail failure/)).not.toBeInTheDocument();
  });

  it("assigns a category by name and clears it with null", async () => {
    const hash = "00112233445566778899aabbccddeeff";
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ id: "1", hash: "00112233445566778899aabbccddeeff", name: "Sample.bin", category: "Sample-Category", progress: 0, state: "stopped", intent: "stopped" }], meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false } });
    const patch = vi.spyOn(client, "patch").mockResolvedValue({});
    render(<DownloadsView
      refreshGeneration={0}
      categories={["Sample-Category", "Other-Category"]}
      client={client}
      run={async (operation) => { await operation(); }}
    />);

    const category = await screen.findByRole("combobox", { name: "Category for Sample.bin" });
    fireEvent.input(category, { target: { value: "Other-Category" } });
    await waitFor(() => expect(patch).toHaveBeenCalledWith("downloads/1", { category: "Other-Category" }));
    fireEvent.input(category, { target: { value: "" } });
    await waitFor(() => expect(patch).toHaveBeenLastCalledWith("downloads/1", { category: null }));
  });

  it.each([
    ["42", "Sample%20%26%20Guide.bin"],
    ["", "Sample%20%26%20Guide.bin"],
    ["", "漢".repeat(1000)],
  ])("prefills an encoded external link with size %j and submits only on confirmation", async (size, name) => {
    const link = `ed2k://|file|${name}|${size}|00112233445566778899aabbccddeeff|/`;
    window.history.replaceState(null, "", `/downloads#ed2k=${encodeURIComponent(link)}`);
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ id: "1", hash: "00112233445566778899aabbccddeeff", name: "Sample.bin", category: "Sample-Category", progress: 0, state: "stopped", intent: "stopped" }], meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false } });
    const post = vi.spyOn(client, "postWithStatus").mockResolvedValue({ status: 201, data: {} });
    render(<DownloadsView refreshGeneration={0} categories={[]} client={client} run={async (operation) => { await operation(); }} />);
    expect(screen.getByRole("textbox", { name: "eD2K links" })).toHaveValue(link);
    expect(post).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Add links" }));
    await waitFor(() => expect(post).toHaveBeenCalledOnce());
    expect(post).toHaveBeenCalledWith("downloads", { source: { type: "ed2k-link", link }, intent: "started", redownload: false }, expect.any(AbortSignal));
    expect(window.location.hash).toBe("");
    await waitFor(() => expect(screen.getByRole("textbox", { name: "eD2K links" })).toHaveValue(""));
  });

  it("rejects ambiguous handoffs and cancels a later link without queuing anything", async () => {
    const link = "ed2k://|file|Sample.bin|42|00112233445566778899aabbccddeeff|/";
    window.history.replaceState(null, "", `/downloads#ed2k=${encodeURIComponent(link)}&ed2k=${encodeURIComponent(link)}`);
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ id: "1", hash: "00112233445566778899aabbccddeeff", name: "Sample.bin", category: "Sample-Category", progress: 0, state: "stopped", intent: "stopped" }], meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false } });
    const post = vi.spyOn(client, "postWithStatus");
    render(<DownloadsView refreshGeneration={0} categories={[]} client={client} run={async (operation) => { await operation(); }} />);
    expect(screen.getByText("Unsupported or malformed eD2K file link")).toBeVisible();
    expect(screen.getByRole("textbox", { name: "eD2K links" })).toHaveValue("");
    window.history.replaceState(null, "", `/downloads#ed2k=${encodeURIComponent(link)}`);
    fireEvent(window, new Event("hashchange"));
    await waitFor(() => expect(screen.getByRole("textbox", { name: "eD2K links" })).toHaveValue(link));
    fireEvent.click(screen.getByRole("button", { name: "Cancel links" }));
    expect(window.location.hash).toBe("");
    expect(screen.getByRole("textbox", { name: "eD2K links" })).toHaveValue("");
    expect(post).not.toHaveBeenCalled();
  });

  it("keeps a bounded link batch ordered, retains correctable inputs and stops at expired authentication", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    const link = (name: string) => `ed2k://|file|${name}.bin|1|00112233445566778899aabbccddeeff|/`;
    const links = [link("First"), link("First"), "malformed", link("Declined"), link("Conflict"), link("Last"), link("Denied"), link("Later")];
    const send = vi.spyOn(client, "postWithStatus")
      .mockResolvedValueOnce({ status: 201, data: {} })
      .mockResolvedValueOnce({ status: 200, data: {} })
      .mockRejectedValueOnce(new RestError("Already recorded", 409, "LOCAL_CONTENT_CHOICE_REQUIRED"))
      .mockRejectedValueOnce(new RestError("Wrong size", 409, "DOWNLOAD_CONFLICT"))
      .mockResolvedValueOnce({ status: 201, data: {} })
      .mockRejectedValueOnce(new RestError("API key expired", 401));
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<DownloadsView refreshGeneration={0} categories={[]} client={client} run={async (operation) => { await operation(); }} />);
    fireEvent.click(screen.getByRole("button", { name: "Add eD2K links" }));
    const input = screen.getByRole("textbox", { name: "eD2K links" });
    fireEvent.input(input, { target: { value: links.join("\n") } });
    fireEvent.click(screen.getByRole("checkbox", { name: "Stopped" }));
    fireEvent.click(screen.getByRole("button", { name: "Add links" }));
    const results = await screen.findByRole("list", { name: "Link results" });
    expect(Array.from(results.querySelectorAll("strong"), (item) => item.textContent)).toEqual([
      "Queued", "Already present", "Failed", "Canceled", "Failed", "Queued", "Failed", "Not attempted",
    ]);
    expect(send).toHaveBeenCalledTimes(6);
    [0, 1, 3, 4, 5, 6].forEach((index, i) => expect(send).toHaveBeenNthCalledWith(i + 1, "downloads",
      { source: { type: "ed2k-link", link: links[index] }, intent: "stopped", redownload: false }, expect.any(AbortSignal)));
    expect(input).toHaveValue([2, 3, 4, 6, 7].map((i) => links[i]).join("\n"));
    expect(confirm).toHaveBeenCalledOnce();
    confirm.mockRestore();
  });

  it("keeps an uncertain write available for review outside the resubmission list", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    const first = "ed2k://|file|First.bin|1|00112233445566778899aabbccddeeff|/";
    const later = first.replace("First", "Later");
    const send = vi.spyOn(client, "postWithStatus")
      .mockRejectedValueOnce(new RestError("Lost acknowledgement", 503, "PERSISTENCE_UNAVAILABLE", {}, "uncertain"));
    render(<DownloadsView refreshGeneration={0} categories={[]} client={client} run={async (operation) => { await operation(); }} />);
    fireEvent.click(screen.getByRole("button", { name: "Add eD2K links" }));
    const input = screen.getByRole("textbox", { name: "eD2K links" });
    fireEvent.input(input, { target: { value: [first, later].join("\n") } });
    fireEvent.click(screen.getByRole("button", { name: "Add links" }));
    const results = await screen.findByRole("list", { name: "Link results" });
    expect(results).toHaveTextContent("Check downloads");
    expect(results).toHaveTextContent(first);
    expect(results).toHaveTextContent("Not attempted");
    expect(input).toHaveValue(later);
    expect(send).toHaveBeenCalledOnce();
  });

  it("retries a local-content choice only after redownload confirmation", async () => {
    const hash = "00112233445566778899aabbccddeeff";
    const link = `ed2k://|file|Sample.bin|1|${hash}|/`;
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ id: "1", hash: "00112233445566778899aabbccddeeff", name: "Sample.bin", category: "Sample-Category", progress: 0, state: "stopped", intent: "stopped" }], meta: { apiVersion: "2.0.0", nextCursor: null, hasMore: false } });
    const post = vi.spyOn(client, "postWithStatus")
      .mockRejectedValueOnce(new RestError(
        "download conflict",
        409,
        "LOCAL_CONTENT_CHOICE_REQUIRED",
        { availability: "present" }
      ))
      .mockResolvedValueOnce({ status: 201, data: {} });
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);

    render(
      <DownloadsView
        refreshGeneration={0}
        categories={[]}
        client={client}
        run={async (operation) => { await operation(); }}
      />
    );

    expect(screen.queryByRole("textbox", { name: "eD2K links" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add eD2K links" }));
    fireEvent.input(screen.getByPlaceholderText("One eD2K link per line"), { target: { value: link } });
    fireEvent.click(screen.getByRole("button", { name: "Add links" }));

    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    expect(post).toHaveBeenNthCalledWith(1, "downloads", { source: { type: "ed2k-link", link }, intent: "started", redownload: false }, expect.any(AbortSignal));
    expect(post).toHaveBeenNthCalledWith(2, "downloads", { source: { type: "ed2k-link", link }, intent: "started", redownload: true }, expect.any(AbortSignal));
    expect(confirm).toHaveBeenCalledTimes(1);
    confirm.mockRestore();
  });
});

function job(id: string, name: string): DownloadSummary {
  return { id, name, hash: "00112233445566778899aabbccddeeff", sizeBytes: 1, progress: 0,
    downloadRateBytesPerSecond: 0, observedSourceCounts: null, intent: "started", state: "queued", waitingReason: "sources",
    category: null, createdAt: 1, updatedAt: 1, completedAt: null };
}
