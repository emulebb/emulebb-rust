import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RestClient, RestError, type Upload } from "../../src/api";
import { uploadFixture, uploadScore } from "../fixtures/mockApi";
import { PageVisible } from "../../src/useRefreshRead";
import { NetworkHealthView, Overview, ServersView, SharingView, UploadsView } from "../../src/views";

afterEach(() => { vi.restoreAllMocks(); });

const run = async (operation: () => Promise<unknown>) => { await operation(); };

describe("canonical view mappings", () => {
  it("distinguishes missing readings from zero work and publisher status from connectivity", () => {
    const rendered = render(<Overview snapshot={null} stats={{}} transfers={null} previewFailed libraryScan={null} kad={{}} />);
    const status = (label: string) => screen.getByText(label).nextElementSibling;
    expect(status("Shared scan")).toHaveTextContent("unavailable");
    expect(status("Hashing")).toHaveTextContent("unavailable");
    expect(status("Server")).toHaveTextContent("unavailable");
    expect(status("Kad")).toHaveTextContent("n/a");
    expect(status("Download")).toHaveTextContent("n/a");
    expect(status("Upload (last 30 s)")).toHaveTextContent("n/a");
    expect(screen.queryByText("No downloads.")).not.toBeInTheDocument();
    expect(screen.queryByText("Hash reads")).not.toBeInTheDocument();

    rendered.rerender(<Overview snapshot={{ status: {
      servers: { connected: true }, runtimeDiagnostics: { kadPublish: { phase: "failed" } }
    } }} stats={{ downloadSpeedKiBps: 0 }} transfers={[]} kad={{ connected: true }}
      libraryScan={{ hashingCount: 0, reloadProgress: { running: false, scannedCount: 0 } }} />);
    expect(status("Server")).toHaveTextContent("connected");
    expect(status("Kad")).toHaveTextContent("Connected");
    expect(status("eD2K publish")).toHaveTextContent("unavailable");
    expect(status("Kad publish")).toHaveTextContent("failed");
    expect(status("Shared scan")).toHaveTextContent("idle");
    expect(status("Hashing")).toHaveTextContent("idle");
    expect(status("Download")).toHaveTextContent("0 B/s");
    expect(screen.getByText("No downloads.")).toBeVisible();
  });

  it("keeps the last server cycle separate from the current connection and shared catalog", () => {
    const view = (connected: boolean, sharedFileCount: number) => <Overview snapshot={{ status: {
      servers: { connected }, runtimeDiagnostics: {
        sharedFileCount, ed2kPublish: { phase: "published", publishedEntries: 1 }, kadPublish: { phase: "waiting" }
      }
    } }} stats={{}} transfers={[]} kad={{ connected: true }} libraryScan={null} />;
    const rendered = render(view(true, 1));
    const phase = () => screen.getByText("eD2K publish").nextElementSibling;
    expect(phase()).toHaveTextContent("offered");
    expect(screen.getByText("Kad publish").nextElementSibling).toHaveTextContent("waiting");
    rendered.rerender(view(false, 1));
    expect(phase()).toHaveTextContent("waiting");
    rendered.rerender(view(true, 0));
    expect(phase()).toHaveTextContent("no files");
  });

  it("coalesces slow root reads, marks stale rows and pauses while hidden without losing the form", async () => {
    const client = new RestClient();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const result = { data: [{ id: "17", path: "/intake", watchEnabled: false, watchState: "disabled",
      managed: true, accessible: true, shareable: true, scanRequired: false, lastScannedAt: null }],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false } };
    const signals: Array<AbortSignal | undefined> = [];
    const pages = vi.spyOn(client, "getPage").mockImplementation(async (path, signal) => {
      if (path.startsWith("library/tags?")) return { data: [], meta: result.meta };
      const call = signals.push(signal);
      if (call === 1) await gate;
      if (call === 2) throw new Error("Try again later");
      return result;
    });
    const view = (generation: number, visible = true) => <PageVisible.Provider value={visible}>
      <SharingView refreshGeneration={generation} directories={null} ignores={null} stats={{}} client={client} run={run} />
    </PageVisible.Provider>;
    const rendered = render(view(0));
    expect(screen.queryByText("No shared folders.")).not.toBeInTheDocument();
    const draft = screen.getByLabelText("Server folder path");
    fireEvent.input(draft, { target: { value: "/pending" } });
    rendered.rerender(view(1));
    rendered.rerender(view(2));
    expect(signals).toHaveLength(1);
    expect(pages).toHaveBeenCalledWith("library/roots?limit=100", expect.any(AbortSignal));
    await act(async () => { release(); });
    expect(await screen.findByText(/Shared folders are stale/)).toBeVisible();
    expect(screen.getByText("/intake")).toBeVisible();
    expect(signals).toHaveLength(2);
    rendered.rerender(view(3, false));
    expect(signals[1]?.aborted).toBe(true);
    expect(signals).toHaveLength(2);
    rendered.rerender(view(3));
    await waitFor(() => expect(screen.queryByText(/Shared folders are stale/)).not.toBeInTheDocument());
    expect(signals).toHaveLength(3);
    expect(screen.getByLabelText("Server folder path")).toHaveValue("/pending");
  });

  it("pages network server endpoints independently of status counts", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ items: [] });
    const pages = vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("servers?") ? [{ address: path.includes("cursor=") ? "second.example" : "first.example", port: 4661 }] : [],
      meta: { apiVersion: "v1", nextCursor: path.includes("cursor=") ? null : "server-next", hasMore: !path.includes("cursor=") }
    }));
    render(<NetworkHealthView serverStatus={{ connected: true, serverCount: 10001 }} transfers={[]}
      refreshGeneration={0} kad={{}} settings={null} client={client} />);
    expect(screen.getByText("Servers").parentElement).toHaveTextContent("1/10001");
    await waitFor(() => expect(screen.getByText("first.example:4661")).toBeVisible());
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    await waitFor(() => expect(screen.getByText("second.example:4661")).toBeVisible());
    expect(screen.queryByText("first.example:4661")).not.toBeInTheDocument();
    expect(pages).toHaveBeenLastCalledWith("servers?limit=100&cursor=server-next");
    expect(screen.getByRole("button", { name: "Next page" })).toBeDisabled();
  });

  it.each([
    ["uploads", "Active Uploads", "Active uploads unavailable.", "Active uploads are stale.", "active", "Active Slots"],
    ["upload-queue", "Upload Queue", "Upload queue unavailable.", "Upload queue is stale.", "waiting", "Waiting"]
  ])("distinguishes a failed %s read from an empty page and marks retained rows stale", async (
    resource, title, unavailable, stale, lane, total
  ) => {
    const client = new RestClient();
    let attempt = 0;
    vi.spyOn(client, "get").mockResolvedValue(uploadFixture());
    vi.spyOn(client, "getPage").mockImplementation(async (path) => {
      const target = path.startsWith(`${resource}?`);
      if (target) {
        attempt++;
        if (attempt === 1 || attempt === 3) throw new RestError("retry later", 503, "SERVICE_UNAVAILABLE");
      }
      const data = target && attempt === 4 ? [] : [uploadFixture({
        id: target ? "affected" : "healthy", address: target ? "192.0.2.1" : "192.0.2.2"
      })];
      return { data, meta: { apiVersion: "v1", nextCursor: null, hasMore: false, total: data.length } };
    });
    const view = (generation: number) => <UploadsView refreshGeneration={generation} client={client} run={run} />;
    const rendered = render(view(0));
    const table = within(screen.getByRole("table", { name: title }));
    expect(table.queryByText("No clients.")).not.toBeInTheDocument();
    expect(await screen.findByText(`${unavailable} retry later`)).toBeVisible();
    expect(screen.getByRole("button", { name: "192.0.2.2:4662" })).toBeVisible();
    expect(screen.queryByText("0 clients")).not.toBeInTheDocument();
    expect(screen.queryByText(`0 ${lane} clients on this page`)).not.toBeInTheDocument();
    expect(table.queryByText("No clients.")).not.toBeInTheDocument();
    expect(screen.getByText(total).nextElementSibling).toHaveTextContent("unknown");
    expect(screen.getByText("Top Requests (page)").nextElementSibling).toHaveTextContent("unknown");

    rendered.rerender(view(1));
    const peer = await table.findByRole("button", { name: "192.0.2.1:4662" });
    expect(screen.queryByText(/retry later/)).not.toBeInTheDocument();
    rendered.rerender(view(2));
    expect(await screen.findByText(`${stale} retry later`)).toBeVisible();
    expect(peer).toBeVisible();
    expect(screen.getByText(total).nextElementSibling).toHaveTextContent("1 (stale)");
    expect(screen.getByText("Top Requests (page)").nextElementSibling).toHaveTextContent("2 (stale)");

    rendered.rerender(view(3));
    expect(await table.findByText("No clients.")).toBeVisible();
    expect(screen.getByText(`0 ${lane} clients on this page`)).toBeVisible();
    expect(screen.getByText(total).nextElementSibling).toHaveTextContent(/^0$/);
    expect(screen.queryByText(/retry later/)).not.toBeInTheDocument();
  });

  it("settles slow peer details before one coalesced refresh and ignores late hidden reads", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("upload-queue?") ? [uploadFixture({ id: "waiting", uploadState: "queued" })] : [],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
    }));
    let first!: (value: Upload) => void;
    let fail!: (error: Error) => void;
    let hidden!: (value: Upload) => void;
    const details = vi.spyOn(client, "get")
      .mockReturnValueOnce(new Promise<Upload>((resolve) => { first = resolve; }))
      .mockReturnValueOnce(new Promise<Upload>((_, reject) => { fail = reject; }))
      .mockReturnValueOnce(new Promise<Upload>((resolve) => { hidden = resolve; }))
      .mockResolvedValue(uploadFixture({ scoreBreakdown: uploadScore(202) }));
    const view = (generation: number, visible = true) => <PageVisible.Provider value={visible}>
      <UploadsView refreshGeneration={generation} client={client} run={run} />
    </PageVisible.Provider>;
    const rendered = render(view(0));
    await waitFor(() => expect(details).toHaveBeenCalledWith("upload-queue/waiting", expect.any(AbortSignal)));
    rendered.rerender(view(1));
    rendered.rerender(view(2));
    expect(details).toHaveBeenCalledOnce();
    await act(async () => { first(uploadFixture({ scoreBreakdown: uploadScore(101) })); });
    expect(details).toHaveBeenCalledTimes(2);
    const score = screen.getByText("Score").nextElementSibling;
    expect(score).toHaveTextContent("101");
    await act(async () => { fail(new Error("retry later")); });
    expect(screen.getByText("Upload details are stale. retry later")).toBeVisible();
    expect(score).toHaveTextContent("101");

    rendered.rerender(view(3));
    expect(details).toHaveBeenCalledTimes(3);
    rendered.rerender(view(4, false));
    expect(details.mock.calls[2][1]?.aborted).toBe(true);
    await act(async () => { hidden(uploadFixture({ scoreBreakdown: uploadScore(999) })); });
    expect(score).toHaveTextContent("101");
    expect(details).toHaveBeenCalledTimes(3);
    rendered.rerender(view(4));
    await waitFor(() => expect(score).toHaveTextContent("202"));
    expect(details).toHaveBeenCalledTimes(4);
    expect(screen.queryByText(/Upload details are stale/)).not.toBeInTheDocument();
  });

  it("coalesces refreshes and retains the last upload page through a 503", async () => {
    const client = new RestClient();
    let release: (() => void) | undefined;
    vi.spyOn(client, "get").mockResolvedValue(uploadFixture());
    let activeCalls = 0;
    vi.spyOn(client, "getPage").mockImplementation(async (path) => {
      const meta = { apiVersion: "v1", nextCursor: null, hasMore: false };
      if (path.startsWith("upload-queue?")) return { data: [], meta };
      activeCalls += 1;
      if (activeCalls === 2) {
        await new Promise<void>((resolve) => { release = resolve; });
        throw new RestError("retry later", 503, "SERVICE_UNAVAILABLE");
      }
      return { data: [uploadFixture()], meta } as never;
    });
    const view = (generation: number) => <UploadsView refreshGeneration={generation} client={client} run={run} />;
    const rendered = render(view(0));
    await waitFor(() => expect(screen.getByRole("cell", { name: "Shared Sample.bin" })).toBeVisible());
    rendered.rerender(view(1));
    rendered.rerender(view(2));
    rendered.rerender(view(3));
    expect(activeCalls).toBe(2);
    expect(screen.getByRole("cell", { name: "Shared Sample.bin" })).toBeVisible();
    await act(async () => { release?.(); });
    await waitFor(() => expect(activeCalls).toBe(3));
    expect(screen.getByRole("cell", { name: "Shared Sample.bin" })).toBeVisible();
  });

  it("refreshes an expired queue cursor and keeps only the current page", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ id: "detail-peer" });
    let attempt = 0;
    const pages = vi.spyOn(client, "getPage").mockImplementation(async (path) => {
      if (path.startsWith("uploads?")) return { data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false, total: 0 } };
      attempt++;
      if (attempt === 2) throw new RestError("upload queue cursor expired", 409, "CURSOR_EXPIRED");
      return { data: [uploadFixture({ address: attempt === 1 ? "192.0.2.1" : "192.0.2.2", uploadState: "queued", queueRank: 1 })],
        meta: { apiVersion: "v1", nextCursor: attempt === 1 ? "next-one" : null, hasMore: attempt === 1, total: attempt === 1 ? 3 : 2 } } as never;
    });
    render(<UploadsView refreshGeneration={0} client={client} run={run} />);
    const paging = within(screen.getByLabelText("Waiting upload pages"));
    await waitFor(() => expect(paging.getByRole("button", { name: "Next page" })).toBeEnabled());
    fireEvent.click(paging.getByRole("button", { name: "Next page" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "192.0.2.2:4662" })).toBeInTheDocument());
    const queueCalls = pages.mock.calls.filter(([path]) => path.startsWith("upload-queue?"));
    expect(queueCalls).toHaveLength(3);
    expect(queueCalls[1][0]).toContain("cursor=next-one");
    expect(queueCalls[2][0]).toBe(queueCalls[0][0]);
    expect(screen.queryByRole("button", { name: "192.0.2.1:4662" })).not.toBeInTheDocument();
    expect(paging.getByRole("button", { name: "Next page" })).toBeDisabled();
  });
  it("shows runtime download work separately from retained history and total process memory", () => {
    render(<Overview snapshot={{ downloads: { unfinished: 1000, completed: 99000 } }} stats={{ downloadResources: {
      active: 17, preparing: 2, waiting: 981,
      concurrency: { mode: "fixed", configuredLimit: 16, target: 16, burstActive: 1 },
      residentMemory: { usedBytes: 33554432, softTargetBytes: 67108864, limitBytes: 134217728 }
    } }} transfers={[]} libraryScan={null} kad={{}} />);
    expect(screen.getByText("17 active / 2 preparing / 981 waiting")).toBeVisible();
    expect(screen.getByText("1000 unfinished / 99000 completed")).toBeVisible();
    expect(screen.getByText("Configured limit 16")).toBeVisible();
    expect(screen.getByText("Active above target").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText(/separate from total daemon memory/)).toBeVisible();
  });

  it("opts a new root into watching without replacing other root choices", async () => {
    const client = new RestClient();
    const post = vi.spyOn(client, "post").mockResolvedValue({});
    const patch = vi.spyOn(client, "patch").mockResolvedValue({});
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    render(<SharingView refreshGeneration={0} directories={null} ignores={null} stats={{}} client={client} run={run} />);
    expect(screen.getByLabelText("Watch for changes")).not.toBeChecked();
    fireEvent.input(screen.getByRole("textbox", { name: "Server folder path" }), { target: { value: "/new" } });
    fireEvent.click(screen.getByLabelText("Watch for changes"));
    fireEvent.click(screen.getByRole("button", { name: "Add root" }));
    await waitFor(() => expect(post).toHaveBeenCalledWith("library/roots", { path: "/new", watchEnabled: true }));
    expect(post).toHaveBeenCalledOnce();
    expect(patch).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByLabelText("Watch for changes")).not.toBeChecked());
  });

  it("updates a managed root watch policy by its ID", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [
      { id: "17", path: "/intake", watchEnabled: false, watchState: "disabled", managed: true, accessible: true, shareable: true, scanRequired: true, lastScannedAt: null }
    ], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    const patch = vi.spyOn(client, "patch").mockResolvedValue({});
    render(<SharingView refreshGeneration={0} directories={null} ignores={null} stats={{}} client={client} run={run} />);
    fireEvent.click(await screen.findByLabelText("Watch /intake"));
    expect(screen.getByText("Scan required")).toBeVisible();
    await waitFor(() => expect(patch).toHaveBeenCalledWith("library/roots/17", { watchEnabled: true }));
    expect(screen.queryByTitle("Remove")).not.toBeInTheDocument();
  });

  it("shows degraded coverage separately from watch policy and scan loss", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [
      { id: "17", path: "/intake", watchEnabled: true, watchState: "degraded", managed: true,
        accessible: true, shareable: true, scanRequired: true, lastScannedAt: null },
      { id: "18", path: "/music", watchEnabled: true, watchState: "reconciling", managed: false,
        accessible: true, shareable: true, scanRequired: true, lastScannedAt: null },
    ], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    render(<SharingView refreshGeneration={0} directories={null} ignores={null} stats={{}} client={client} run={run} />);
    expect(await screen.findByText("Watcher degraded")).toBeVisible();
    expect(screen.getByText("Recovering watcher")).toBeVisible();
    expect(screen.getAllByText("Scan required")).toHaveLength(2);
    expect(screen.getByLabelText("Watch /intake")).toBeChecked();
  });

  it("uses total shared-file diagnostics rather than a bounded snapshot page and does not invent shared bytes", () => {
    vi.spyOn(RestClient.prototype, "getPage").mockResolvedValue({ data: [], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    const { unmount } = render(<Overview snapshot={{ status: { runtimeDiagnostics: { sharedFileCount: 1001 } } }}
      stats={{ sharedFiles: 3, sharedBytes: 123 }} transfers={[]} libraryScan={null} kad={{}} />);
    expect(screen.getByText("Shared").parentElement).toHaveTextContent("1001");
    expect(screen.getByText("Shared bytes").nextElementSibling).toHaveTextContent("n/a");
    unmount();
    render(<SharingView refreshGeneration={0} directories={null} ignores={null} stats={{ sharedFiles: 3, sharedBytes: 123 }}
      sharedFileCount={1001} client={new RestClient()} run={run} />);
    expect(screen.getByText("Shared Files").parentElement).toHaveTextContent("1001");
    expect(screen.getByText("Shared Bytes").parentElement).toHaveTextContent("n/a");
  });

  it("pages active uploads and uses actual rate, duration and detail score fields", async () => {
    const client = new RestClient();
    const first = uploadFixture();
    const second = uploadFixture({ id: "second", address: "192.0.2.12" });
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("upload-queue?") ? [] : [path.includes("cursor=") ? second : first],
      meta: { apiVersion: "v1", nextCursor: path.startsWith("uploads?") && !path.includes("cursor=") ? "next-active" : null,
        hasMore: path.startsWith("uploads?") && !path.includes("cursor="), total: path.startsWith("uploads?") ? 2 : 0 }
    }) as never);
    vi.spyOn(client, "get").mockResolvedValue(uploadFixture({ scoreBreakdown: { score: 123, creditRatio: 1,
      filePriorityScore: 1, lowRatioApplied: false, lowRatioBonus: 0,
      lowIdPenaltyApplied: false, lowIdDivisor: 1, oldClientPenaltyApplied: false } }));
    render(<UploadsView refreshGeneration={0} client={client} run={run} />);
    await waitFor(() => expect(screen.getByText("Score").nextElementSibling).toHaveTextContent("123"));
    expect(screen.getByText("Wait time").nextElementSibling).toHaveTextContent("12s");
    expect(screen.getByText("Upload duration").nextElementSibling).toHaveTextContent("3s");
    const paging = within(screen.getByLabelText("Active upload pages"));
    fireEvent.click(paging.getByRole("button", { name: "Next page" }));
    await screen.findByRole("button", { name: "192.0.2.12:4662" });
    expect(screen.queryByRole("button", { name: "192.0.2.10:4662" })).not.toBeInTheDocument();
  });

  it("ignores detail responses for a previously selected peer", async () => {
    const client = new RestClient();
    vi.spyOn(client, "getPage").mockImplementation(async (path) => ({
      data: path.startsWith("uploads?") ? [uploadFixture({ id: "first", address: "192.0.2.1" }), uploadFixture({ id: "second", address: "192.0.2.2" })] : [],
      meta: { apiVersion: "v1", nextCursor: null, hasMore: false }
    }) as never);
    let first!: (value: Upload) => void;
    let second!: (value: Upload) => void;
    const details = vi.spyOn(client, "get").mockReturnValueOnce(new Promise<Upload>((done) => { first = done; }))
      .mockReturnValueOnce(new Promise<Upload>((done) => { second = done; }));
    render(<UploadsView refreshGeneration={0} client={client} run={run} />);
    await waitFor(() => expect(details).toHaveBeenCalledWith("uploads/first", expect.any(AbortSignal)));
    fireEvent.click(await screen.findByRole("button", { name: "192.0.2.2:4662" }));
    expect(details.mock.calls[0][1]?.aborted).toBe(true);
    expect(details).toHaveBeenLastCalledWith("uploads/second", expect.any(AbortSignal));
    second(uploadFixture({ id: "second", scoreBreakdown: uploadScore(200) }));
    first(uploadFixture({ id: "first", scoreBreakdown: uploadScore(999) }));
    await waitFor(() => expect(screen.getByText("score").parentElement).toHaveTextContent("200"));
    expect(screen.queryByText("999")).not.toBeInTheDocument();
  });

  it("disables a server through its immutable ID", async () => {
    const client = new RestClient();
    const patch = vi.spyOn(client, "patch").mockResolvedValue({ enabled: false });
    vi.spyOn(client, "getPage").mockResolvedValue({ data: [{ id: "17", address: "192.0.2.1", port: 4661, name: "Sample Server", enabled: true }], meta: { apiVersion: "v1", nextCursor: null, hasMore: false } });
    render(<ServersView status={{}} client={client} run={run} />);
    await screen.findByTitle("Disable");
    expect(screen.getAllByTitle("Disable")).toHaveLength(1);
    expect(screen.queryByTitle("Delete")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTitle("Disable"));
    await waitFor(() => expect(patch).toHaveBeenCalledOnce());
    expect(patch).toHaveBeenCalledWith("servers/17", { enabled: false });
  });
});
