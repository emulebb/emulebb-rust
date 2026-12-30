import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { describe, expect, it, vi } from "vitest";
import { RestClient, type SearchObservation } from "../../src/api";
import { ReportedNameTooltip, SearchObservations } from "../../src/searchObservations";
import { corroboratedNameDisagreement } from "../../src/searchNameAdvisory";
import { emptySearchLocalEvidence } from "../fixtures/searchLocalEvidence";

function row(id: string, name: string): SearchObservation {
  return { id, rawName: name, normalizedName: name, origin: "server", reporterEndpoint: null,
    publisherId: null, comment: null,
    sizeBytes: null, sources: 0, completeSources: null, sourceClientId: null, sourceClientPort: null,
    fileType: null, media: { artist: null, album: null, title: null, lengthSeconds: null, bitrateKbps: null, codec: null },
    rating: null, aichHash: null, complete: null, directory: null,
    firstSeenAt: 10, lastSeenAt: 20, observationCount: 1 };
}
const meta = (cursor: string | null) => ({ apiVersion: "v1", nextCursor: cursor, hasMore: cursor !== null });

function reportedName(name: string, endpoint: string): SearchObservation {
  return { ...row(endpoint + name, name), reporterEndpoint: endpoint };
}

const firstGroup = [
  reportedName("Aurora Archive.mkv", "192.0.2.1:4661"),
  reportedName("Aurora Archive.mkv", "192.0.2.2:4661")
];
const secondGroup = [
  reportedName("Granite Ledger.mkv", "192.0.2.3:4661"),
  reportedName("Granite Ledger.mkv", "192.0.2.4:4661")
];

describe("filename disagreement", () => {
  it("groups formatting, release tags and recognizable aliases and suppresses cross-script evidence", () => {
    const crossScriptName = "\u0410\u0431\u0432 \u0413\u0434\u0435.mkv";
    expect(corroboratedNameDisagreement([...firstGroup,
      reportedName("AURORA.archive.1080p.mkv", "192.0.2.3:4661"),
      reportedName("Archive Aurora [FR].mkv", "192.0.2.4:4661"),
      reportedName("Other Work aka Aurora Archive.mkv", "192.0.2.5:4661"),
      reportedName("Other Work (translation).mkv", "192.0.2.6:4661"),
      reportedName(crossScriptName, "192.0.2.7:4661"),
      reportedName(crossScriptName, "192.0.2.8:4661")
    ])).toBeNull();
  });

  it("counts one vote per address, excludes ambiguous reporters, and bounds the sample", () => {
    expect(corroboratedNameDisagreement([...firstGroup, secondGroup[0],
      reportedName("Granite Ledger.mkv", "192.0.2.3:4662")
    ])).toBeNull();
    expect(corroboratedNameDisagreement([...firstGroup, ...secondGroup,
      reportedName("Granite Ledger.mkv", "192.0.2.1:4662")
    ])).toBeNull();
    expect(corroboratedNameDisagreement([...Array(25).fill(firstGroup).flat(), ...secondGroup])).toBeNull();
    expect(corroboratedNameDisagreement([...firstGroup, ...secondGroup].reverse()))
      .toEqual(["Aurora Archive.mkv", "Granite Ledger.mkv"]);
  });
});

describe("ReportedNameTooltip", () => {
  it("reveals a focused name below the viewport before positioning its preview", async () => {
    const client = new RestClient();
    const getPage = vi.spyOn(client, "getPage").mockResolvedValue({ data: [row("1", "Manual.pdf")], meta: meta(null) });
    render(<ReportedNameTooltip client={client} session="7" claim="11" name="Guide.pdf" />);
    const name = screen.getByText("Guide.pdf");
    let top = window.innerHeight + 100;
    vi.spyOn(name, "getBoundingClientRect").mockImplementation(() => new DOMRect(20, top, 90, 20));
    name.scrollIntoView = (options) => {
      if (typeof options === "object" && options.behavior === "instant") top = window.innerHeight - 20;
    };
    act(() => name.focus());
    await screen.findByText("Manual.pdf");
    expect(screen.getByRole("tooltip")).toHaveStyle({ bottom: "20px" });
    fireEvent.scroll(document);
    expect(name).toHaveFocus();
    expect(screen.getByRole("tooltip")).toHaveTextContent("Manual.pdf");
    expect(getPage).toHaveBeenCalledOnce();
  });

  it("keeps one pending request as keyboard focus scrolls a result into view", async () => {
    const client = new RestClient();
    let resolvePage!: (page: { data: SearchObservation[]; meta: ReturnType<typeof meta> }) => void;
    const getPage = vi.spyOn(client, "getPage")
      .mockImplementation(() => new Promise((resolve) => { resolvePage = resolve; }));
    const view = () => <div class="table-wrap">
      <ReportedNameTooltip client={client} session="7" claim="11" name="Guide.pdf" />
    </div>;
    const { rerender } = render(view());
    const name = screen.getByText("Guide.pdf");
    const table = name.parentElement!;
    vi.spyOn(table, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 400, 200));
    const bounds = vi.spyOn(name, "getBoundingClientRect").mockReturnValue(new DOMRect(24, 144, 90, 20));
    act(() => name.focus());
    expect(await screen.findByRole("tooltip")).toHaveStyle({ left: "24px", top: "164px" });
    const signal = getPage.mock.calls[0][1];
    rerender(view());
    bounds.mockReturnValue(new DOMRect(10, 120, 90, 20));
    fireEvent.scroll(table, { bubbles: false });
    expect(name).toHaveFocus();
    expect(signal?.aborted).toBe(false);
    expect(screen.getByRole("tooltip")).toHaveStyle({ left: "10px", top: "140px" });
    await act(async () => {
      resolvePage({ data: [row("1", "Manual.pdf")], meta: meta(null) });
    });
    expect(screen.getByRole("tooltip")).toHaveTextContent("Manual.pdf");
    expect(getPage).toHaveBeenCalledOnce();
    fireEvent.keyDown(name, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).toBeNull();
    expect(name).toHaveFocus();
  });

  it("dismisses hover previews and names scrolled outside the table", async () => {
    const client = new RestClient();
    const getPage = vi.spyOn(client, "getPage").mockResolvedValue({ data: [], meta: meta(null) });
    render(<div class="table-wrap">
      <ReportedNameTooltip client={client} session="7" claim="11" name="Guide.pdf" />
    </div>);
    const name = screen.getByText("Guide.pdf");
    const table = name.parentElement!;
    vi.spyOn(table, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 300, 150));
    const bounds = vi.spyOn(name, "getBoundingClientRect").mockReturnValue(new DOMRect(20, 30, 90, 20));
    fireEvent.mouseEnter(name);
    await screen.findByRole("tooltip");
    fireEvent.scroll(table);
    expect(screen.queryByRole("tooltip")).toBeNull();
    act(() => name.focus());
    await screen.findByRole("tooltip");
    bounds.mockReturnValue(new DOMRect(-110, 30, 90, 20));
    fireEvent.scroll(table);
    expect(screen.queryByRole("tooltip")).toBeNull();
    expect(getPage).toHaveBeenCalledTimes(2);
  });
});

describe("SearchObservations", () => {
  it("resets pagination when switching between search observations and retained Kad notes", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ local: emptySearchLocalEvidence });
    const getPage = vi.spyOn(client, "getPage")
      .mockResolvedValueOnce({ data: [row("1", "Initial result")], meta: meta("member-next") })
      .mockResolvedValueOnce({ data: [row("2", "Later result")], meta: meta(null) })
      .mockResolvedValueOnce({ data: [{ ...row("3", "Remote name"), origin: "kad",
        comment: "Retained Kad comment", rating: 0, observationCount: 2 }], meta: meta("note-next") })
      .mockResolvedValueOnce({ data: [row("4", "Initial result")], meta: meta(null) });
    render(<SearchObservations client={client} session="7" claim="11" close={() => {}} />);

    await screen.findByText("Initial result");
    fireEvent.click(screen.getByRole("button", { name: "Next observations page" }));
    await screen.findByText("Later result");
    fireEvent.click(screen.getByRole("button", { name: "Kad notes" }));
    await screen.findByText("Retained Kad comment");
    expect(screen.getByRole("button", { name: "Kad notes" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("0/5")).toBeVisible();
    expect(screen.getByText("Times received for this file claim")).toBeInTheDocument();
    expect(getPage).toHaveBeenNthCalledWith(3, "searches/7/results/11/observations?limit=50&scope=notes", expect.any(AbortSignal));

    fireEvent.click(screen.getByRole("button", { name: "Search observations" }));
    await screen.findByText("Initial result");
    expect(screen.queryByText("Retained Kad comment")).not.toBeInTheDocument();
    expect(getPage).toHaveBeenNthCalledWith(4, "searches/7/results/11/observations?limit=50", expect.any(AbortSignal));
  });

  it("invalidates a pending membership read before selecting Kad notes", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ local: emptySearchLocalEvidence });
    let settleMembership!: (value: { data: SearchObservation[]; meta: ReturnType<typeof meta> }) => void;
    const getPage = vi.spyOn(client, "getPage")
      .mockImplementationOnce(() => new Promise((resolve) => { settleMembership = resolve; }))
      .mockResolvedValueOnce({ data: [], meta: meta(null) });
    render(<SearchObservations client={client} session="7" claim="11" close={() => {}} />);
    await waitFor(() => expect(getPage).toHaveBeenCalledOnce());
    const signal = getPage.mock.calls[0][1];
    expect(signal?.aborted).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "Kad notes" }));
    expect(signal?.aborted).toBe(true);
    await act(async () => {
      settleMembership({ data: [row("1", "Late member")], meta: meta("old-cursor") });
    });
    await screen.findByText("No Kad notes for this file claim.");
    expect(screen.queryByText("Late member")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next observations page" })).toBeDisabled();
  });

  it("retains the advisory from the first page without additional provenance reads", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ local: emptySearchLocalEvidence });
    const getPage = vi.spyOn(client, "getPage")
      .mockResolvedValueOnce({ data: [...firstGroup, ...secondGroup], meta: meta("next") })
      .mockResolvedValueOnce({ data: [row("99", "Later.bin")], meta: meta(null) });
    render(<SearchObservations client={client} session="7" claim="11" close={() => {}} />);
    await screen.findByText("Different filenames reported in these observations.");
    fireEvent.click(screen.getByRole("button", { name: "Next observations page" }));
    await screen.findByText("Later.bin");
    expect(screen.getByText("Different filenames reported in these observations.")).toBeVisible();
    expect(getPage).toHaveBeenCalledTimes(2);
  });

  it("replaces each bounded page and preserves the difference between zero and unknown", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ local: {
      ...emptySearchLocalEvidence, inLibrary: true, lastCancellation: { downloadId: "3", cancelledAt: 10 }
    } });
    const get = vi.spyOn(client, "getPage")
      .mockResolvedValueOnce({ data: [{ ...row("1", "Alpha.bin"), origin: "kad", publisherId: "53".repeat(16), comment: "Remote note" }], meta: meta("next") })
      .mockResolvedValueOnce({ data: [row("2", "Beta.bin")], meta: meta(null) })
      .mockResolvedValueOnce({ data: [row("1", "Alpha.bin")], meta: meta("next") });
    const close = vi.fn();
    render(<SearchObservations client={client} session="7" claim="11" close={close} />);
    await screen.findByText("Alpha.bin");
    expect(screen.getByText("Last cancelled")).toBeInTheDocument();
    expect(screen.getByText("Remote note")).toBeInTheDocument();
    expect(screen.getByText("53".repeat(16))).toBeInTheDocument();
    expect(screen.getByText("0")).toBeInTheDocument();
    expect(screen.getAllByText("Unknown").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: "Next observations page" }));
    await screen.findByText("Beta.bin");
    expect(screen.queryByText("Alpha.bin")).not.toBeInTheDocument();
    expect(get).toHaveBeenNthCalledWith(2, "searches/7/results/11/observations?limit=50&cursor=next", expect.any(AbortSignal));
    expect(screen.getByRole("button", { name: "Next observations page" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "First observations page" }));
    await screen.findByText("Alpha.bin");
    expect(screen.queryByText("Beta.bin")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close observations" }));
    expect(close).toHaveBeenCalledOnce();
  });
  it("shows a failed read once and retries only after explicit action", async () => {
    const client = new RestClient();
    vi.spyOn(client, "get").mockResolvedValue({ local: emptySearchLocalEvidence });
    const get = vi.spyOn(client, "getPage").mockRejectedValueOnce(new Error("Read failed"))
      .mockResolvedValueOnce({ data: [], meta: meta(null) });
    render(<SearchObservations client={client} session="7" claim="11" close={() => {}} />);
    await screen.findByRole("alert");
    expect(get).toHaveBeenCalledOnce();
    fireEvent.click(screen.getByRole("button", { name: "Retry observations" }));
    await waitFor(() => expect(screen.getByText("No observations.")).toBeInTheDocument());
    expect(get).toHaveBeenCalledTimes(2);
  });
});
