import { fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RestClient } from "../../src/api";
import { DiagnosticsView } from "../../src/views";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("DiagnosticsView", () => {
  it.each([
    { memory: 67_108_864, cpu: 125.5, interval: 2_000, memoryText: "64 MiB", cpuText: "125.5%" },
    { memory: 0, cpu: 0, interval: 1_000, memoryText: "0 B", cpuText: "0.0%" },
    { memory: null, cpu: null, interval: null, memoryText: "n/a", cpuText: "n/a" }
  ])("shows process memory and CPU without inventing unavailable values ($cpuText)", ({ memory, cpu, interval, memoryText, cpuText }) => {
    render(
      <DiagnosticsView
        app={{}}
        capabilities={{}}
        runtimeDiagnostics={{ processResources: {
          sampledAt: 0,
          residentMemoryBytes: memory,
          cpuUsagePercent: cpu,
          cpuSampleIntervalMs: interval
        } }}
        eventStreamStatus={{
          mode: "polling", enabled: true, connected: false, reconnectAttempts: 0,
          pollIntervalMs: 1_000, retryIntervalMs: 1_000
        }}
        client={new RestClient()}
        run={async (operation) => { await operation(); }}
      />
    );
    expect(screen.getByText("Resident memory").parentElement).toHaveTextContent(memoryText);
    expect(screen.getByText("CPU usage").parentElement).toHaveTextContent(cpuText);
    expect(screen.getByText(/Sampled /)).toHaveTextContent(new Date(0).toLocaleTimeString());
    expect(screen.getByText(/100% means one fully occupied core/)).toBeInTheDocument();
    if (interval === null) {
      expect(screen.getByText(/CPU usage needs two samples/)).toBeInTheDocument();
    } else {
      expect(screen.getByText(new RegExp(`CPU average over ${(interval / 1_000).toFixed(1)} s`))).toBeInTheDocument();
    }
  });

  it("distinguishes a stopped database worker, congestion and blocked subsystems", () => {
    const counters = { admitted: 13, slowAdmission: 0, slowQueue: 1, slowService: 0, slowPublication: 0 };
    const view = (available: boolean, faulted: boolean) => (
      <DiagnosticsView
        app={{}} capabilities={{}} client={new RestClient()}
        run={async (operation) => { await operation(); }}
        eventStreamStatus={{
          mode: "polling", enabled: true, connected: false, reconnectAttempts: 0,
          pollIntervalMs: 1_000, retryIntervalMs: 1_000
        }}
        runtimeDiagnostics={{
          p2pEgressBlocked: true, diagnosticOutputBlocked: false, downloadsWaitingForStorage: 11,
          persistence: { available, faulted, busy: 7, slowThresholdMs: 100, operator: counters,
            bulk: { ...counters, slowService: 4 }, background: counters }
        }}
      />
    );
    const { rerender } = render(view(false, false));
    const panel = within(screen.getByRole("region", { name: "Subsystem health" }));
    expect(panel.getByText("Database worker").parentElement).toHaveTextContent("Not started");
    expect(panel.queryByText(/database worker failed/)).toBeNull();
    rerender(view(true, false));
    expect(panel.getByText("Outbound peer traffic").parentElement).toHaveTextContent("Blocked");
    expect(panel.getByText("Diagnostic output").parentElement).toHaveTextContent("Allowed");
    expect(panel.getByText("Waiting for storage").parentElement).toHaveTextContent("11");
    expect(panel.getByText("Busy rejections").parentElement).toHaveTextContent("7");
    fireEvent.click(panel.getByText("Database work by class"));
    expect(panel.getByText("Bulk").parentElement).toHaveTextContent("Slow operations 4");
    expect(panel.getByText("Operator").parentElement).toHaveTextContent("Slow queue waits 1");
    rerender(view(true, true));
    expect(panel.getByText("Database worker").parentElement).toHaveTextContent("Faulted");
    expect(panel.getByText(/database worker failed/)).toBeInTheDocument();
  });

  it("separates first publication, late refresh, local acknowledgements and destination pressure", () => {
    const props = {
      app: {}, capabilities: {}, client: new RestClient(),
      eventStreamStatus: {
        mode: "polling" as const, enabled: true, connected: false, reconnectAttempts: 0,
        pollIntervalMs: 1_000, retryIntervalMs: 1_000
      },
      run: async (operation: () => Promise<unknown>) => { await operation(); }
    };
    const coverage = {
      eligibleFiles: 100_000, firstSourceDue: 11, overdueSources: 2, firstKeywordDue: 8, overdueKeywords: 3,
      attemptedFiles: 51, acknowledgedFiles: 44, attemptedKeywordFiles: 92, acknowledgedKeywordFiles: 69,
      maxSourceOverdueMillis: 27_000, maxKeywordOverdueMillis: 15_000, sourceSlots: 8, keywordSlots: 4,
      publishPacketsPerSecond: 86, operatorMaxPacketsPerSecond: 128, effectiveMaxPacketsPerSecond: 128,
      capacityLimited: true, limitingFactor: "destinationWindow" as const, countsTruncated: true,
      indexComplete: false, windowSeconds: 34, lookupDatagrams: 522, storeDatagrams: 316, destinationDeferrals: 12
    };
    const renderView = (value?: typeof coverage) => (
      <DiagnosticsView {...props} runtimeDiagnostics={{ kadPublish: { phase: "running", coverage: value } }} />
    );
    const { rerender } = render(renderView(coverage));
    const region = within(screen.getByRole("region", { name: "Kad publication" }));
    expect(region.getByText(/100000 eligible files so far/)).toHaveTextContent("Packet budget 86/s");
    expect(region.getByText(/may fall behind/)).toHaveTextContent("destination pacing window");
    expect(region.getByText("Overdue sources").parentElement).toHaveTextContent("2");
    expect(region.getByText("Longest keyword delay").parentElement).toHaveTextContent("15s");
    expect(region.getByText("Source attempts").parentElement).toHaveTextContent("≥51");
    expect(region.getByText("Keyword acknowledgements").parentElement).toHaveTextContent("≥69");
    expect(region.getByText(/lower bounds/)).toHaveTextContent("another client");
    expect(region.getByText(/12 destination deferrals/)).toBeInTheDocument();
    rerender(renderView({ ...coverage, capacityLimited: false, indexComplete: true, countsTruncated: false }));
    expect(region.queryByText(/may fall behind|lower bounds|Indexing is in progress/)).toBeNull();
    expect(region.getByText("44")).toBeInTheDocument();
    rerender(renderView());
    expect(screen.queryByRole("region", { name: "Kad publication" })).toBeNull();
    expect(screen.getByText("Kad Publish").parentElement).toHaveTextContent("running");
  });

  it("downloads caller-owned inline diagnostic bundles", async () => {
    const bundle = {
      schema: "emulebb.diagnostic-bundle.v8" as const,
      capturedAt: 1792931696,
      summary: { artifactFileCount: 1, missingArtifactFamilies: [], issueCount: 0 }
    };
    const client = new RestClient();
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    const capture = vi.spyOn(client, "captureDiagnosticBundle").mockResolvedValue(bundle);
    const createObjectURL = vi.fn(() => "blob:diagnostic-bundle");
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("URL", class extends URL {
      static createObjectURL = createObjectURL;
      static revokeObjectURL = revokeObjectURL;
    });
    let downloadedFileName = "";
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloadedFileName = this.download;
    });

    render(
      <DiagnosticsView
        app={{}}
        capabilities={{}}
        runtimeDiagnostics={null}
        eventStreamStatus={{
          mode: "polling",
          enabled: true,
          connected: false,
          reconnectAttempts: 0,
          pollIntervalMs: 1_000,
          retryIntervalMs: 1_000
        }}
        client={client}
        run={async (operation) => { await operation(); }}
      />
    );

    expect(screen.getByText("CPU usage").parentElement).toHaveTextContent("n/a");
    expect(screen.getByText("Resident memory").parentElement).toHaveTextContent("n/a");
    fireEvent.click(screen.getByRole("button", { name: "Capture private bundle" }));
    expect(confirm).toHaveBeenCalledWith(expect.stringMatching(/private.*API key.*local paths.*content and peer identifiers.*raw logs and diagnostic data/i));
    expect(capture).not.toHaveBeenCalled();
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(screen.queryByText(/Downloaded:/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Capture private bundle" }));
    await waitFor(() => expect(capture).toHaveBeenCalledOnce());
    expect(capture).toHaveBeenCalledWith(16 * 1024 * 1024);
    expect(createObjectURL).toHaveBeenCalledOnce();
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:diagnostic-bundle");
    expect(downloadedFileName).toBe("emulebb-rust-diagnostic-bundle-1792931696.json");
    expect(screen.getByText(`Downloaded: ${downloadedFileName}`)).toBeInTheDocument();
  });

  it("loads storage separately, keeps configured paths distinct, and retains the last reading on refresh failure", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>();
    let respond!: (response: Response) => void;
    fetch.mockReturnValueOnce(new Promise((resolve) => { respond = resolve; }));
    fetch.mockRejectedValueOnce(new Error("Mount timed out"));
    const client = new RestClient({ fetch });

    render(<DiagnosticsView app={{}} capabilities={{}} runtimeDiagnostics={null}
      eventStreamStatus={{ mode: "polling", enabled: false, connected: false, reconnectAttempts: 0, pollIntervalMs: 1000, retryIntervalMs: 1000 }}
      client={client} run={async (operation) => { await operation(); }} focusStorage />);

    const storagePanel = screen.getByRole("region", { name: "Storage" });
    expect(storagePanel).toHaveFocus();
    const storage = within(storagePanel);
    const refresh = storage.getByRole("button", { name: "Refresh storage" });
    expect(screen.getByRole("heading", { name: "Daemon resources" })).toBeInTheDocument();
    expect(storage.getByRole("status")).toHaveTextContent("Loading storage");
    expect(refresh).toBeDisabled();
    expect(fetch).toHaveBeenCalledOnce();
    expect(fetch).toHaveBeenCalledWith("/api/v1/storage", expect.objectContaining({ method: "GET" }));
    respond(Response.json({ data: { locations: [{
      path: "/srv/downloads", displayPath: "/srv/downloads",
      roles: [{ kind: "incoming" }, { kind: "categoryTemp", name: "Film" }],
      totalBytes: 2 ** 31, availableBytes: 0
    }, {
      path: "/mnt/shared", displayPath: "/srv/shared",
      roles: [{ kind: "shared" }], totalBytes: 2 ** 31, availableBytes: 0
    }, {
      path: null, displayPath: "/mnt/offline-\\xFF", roles: [{ kind: "categoryIncoming", name: "Music" }],
      totalBytes: null, availableBytes: null
    }] } }));

    const table = within(await storage.findByRole("table", { name: "Storage locations" }));
    expect(table.getByRole("row", { name: /srv\/downloads/ })).toHaveTextContent("Incoming downloads, Category temp · Film");
    expect(table.getByRole("row", { name: /srv\/shared/ })).toHaveTextContent("Shared files");
    expect(table.queryByText("/mnt/shared")).not.toBeInTheDocument();
    expect(table.getAllByText("0 B")).toHaveLength(2);
    expect(table.getAllByText("2.0 GiB")).toHaveLength(2);
    expect(table.getAllByText("Unavailable")).toHaveLength(2);
    expect(table.getByRole("row", { name: /mnt\/offline/ })).toHaveTextContent("Category incoming · Music");
    expect(table.getByText("/mnt/offline-\\xFF")).toBeInTheDocument();

    fireEvent.click(refresh);
    expect(await storage.findByRole("alert")).toHaveTextContent("Mount timed out");
    expect(storage.getByRole("alert")).toHaveTextContent("Showing the last successful reading");
    expect(table.getByText("/srv/downloads")).toBeInTheDocument();
    expect(refresh).toBeEnabled();
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("runs explicit crash and shutdown actions directly without typing or dialogs", async () => {
    const client = new RestClient();
    const post = vi.spyOn(client, "post").mockResolvedValue({ ok: true });
    const confirm = vi.spyOn(window, "confirm");
    render(<DiagnosticsView app={{}} capabilities={{}} runtimeDiagnostics={null}
      eventStreamStatus={{ mode: "polling", enabled: false, connected: false, reconnectAttempts: 0, pollIntervalMs: 1000, retryIntervalMs: 1000 }}
      client={client} run={async (operation) => { await operation(); }} />);
    expect(screen.queryByPlaceholderText("Type CRASH")).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText("Type SHUTDOWN")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Crash test" }));
    fireEvent.click(screen.getByRole("button", { name: "Shutdown" }));
    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    expect(post).toHaveBeenCalledWith("diagnostics/crash-tests", { confirmCrash: true });
    expect(post).toHaveBeenCalledWith("app/shutdown", { confirmShutdown: true });
    expect(confirm).not.toHaveBeenCalled();
  });
});
