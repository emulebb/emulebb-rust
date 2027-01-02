import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, expect, it, vi } from "vitest";
import { RestClient, RestError } from "../../src/api";
import { PeerDownloads, PEER_SELECTION_LIMIT } from "../../src/peerDownloads";
import { FriendsView } from "../../src/views";

afterEach(() => { vi.restoreAllMocks(); });

const peer = { id: "3", userHash: "aa".repeat(16), endpoint: "192.0.2.20:4662", friendName: null,
  connected: true, browseAvailable: true, lastSeenAt: 100, lastAttemptAt: 120,
  lastAttemptStatus: "complete", lastSuccessfulAt: 120 };
const meta = { apiVersion: "v1", nextCursor: null, hasMore: false };
const file = (id: number) => ({
  fileHash: (id + 1).toString(16).padStart(32, "0"), displayName: `File ${id}.bin`, directory: null, sizeBytes: id + 1,
});
const job = (id: number) => ({ hash: file(id).fileHash, sizeBytes: file(id).sizeBytes });
const reply = (id: number, status = 201) => ({ status, data: job(id) });
const choice = () => new RestError("Already local", 409, "LOCAL_CONTENT_CHOICE_REQUIRED");

async function browse(total: number) {
  const client = new RestClient();
  const session = new AbortController();
  const pages = vi.spyOn(client, "getPage").mockResolvedValue({ data: [peer], meta });
  const start = vi.spyOn(client, "post").mockResolvedValue({ ok: true, alreadyPending: false, browseId: "7" });
  const get = vi.spyOn(client, "get").mockImplementation(async path => {
    const offset = Number(new URLSearchParams(path.split("?")[1]).get("offset"));
    const saved = path.includes("browse-snapshot");
    const count = saved ? total : 101;
    const files = Array.from({ length: Math.min(100, count - offset) }, (_, i) => file(offset + i));
    return saved ? { savedAt: path.includes("filter=") ? 125 : 120, files, total: count, offset }
      : { browseId: "7", status: "complete", files, total: count, offset };
  });
  const send = vi.spyOn(client, "postWithStatus");
  const view = (show: boolean, categories = ["Media"]) => <PeerDownloads client={client} session={session.signal} categories={categories}>
    {show ? <FriendsView client={client} refreshGeneration={0} run={async operation => { await operation(); }} /> : <div>Another tab</div>}
  </PeerDownloads>;
  const { rerender } = render(view(true));
  fireEvent.click(await screen.findByRole("button", { name: "View saved files" }));
  const heading = await screen.findByRole("heading", { name: `Shared files from ${peer.endpoint}` });
  const panel = within(heading.closest("section")!);
  const select = (id: number) => panel.findByRole("checkbox", { name: `Select ${file(id).displayName}` });
  const click = (name: string) => fireEvent.click(panel.getByRole("button", { name }));
  await select(0);
  return { get, pages, start, send, panel, select, click, session,
    categories: (names: string[]) => rerender(view(true, names)), navigate: () => rerender(view(false)) };
}

it("drops overlapping selections across live and saved listings, including a newer snapshot", async () => {
  const { click, panel, select, start, send, get } = await browse(3);
  fireEvent.click(await select(0));
  click("Browse now");
  expect(await select(0)).not.toBeChecked();
  fireEvent.click(await select(0));
  click("Next");
  fireEvent.click(await select(100));
  expect(panel.getByRole("button", { name: "Queue selected (2)" })).toBeEnabled();
  click("View last saved list");
  expect(await select(0)).not.toBeChecked();
  fireEvent.click(await select(0));
  fireEvent.input(panel.getByRole("textbox", { name: "Filter shared files" }), { target: { value: "File" } });
  expect(await select(0)).not.toBeChecked();
  expect(panel.getByRole("button", { name: "Queue selected (0)" })).toBeDisabled();
  expect(start.mock.calls).toEqual([["peers/3/operations/browse"]]);
  get.mockResolvedValueOnce({ browseId: "8", status: "complete", files: [file(1)], total: 1, offset: 0 });
  click("Browse now");
  expect(await panel.findByRole("alert")).toHaveTextContent("The peer listing changed");
  expect(send).not.toHaveBeenCalled();
});

it("keeps the stopped destination when a duplicate races with removal and retries only the rejected file", async () => {
  const { panel, select, click, send, categories } = await browse(3);
  let release!: () => void;
  send.mockResolvedValueOnce(reply(0))
    .mockImplementationOnce(() => new Promise(resolve => { release = () => resolve(reply(1, 200)); }))
    .mockRejectedValueOnce(new RestError("Unknown category", 400, "INVALID_ARGUMENT"))
    .mockResolvedValueOnce(reply(2));
  for (let i = 0; i < 3; i++) fireEvent.click(await select(i));
  const destination = panel.getByRole("combobox", { name: "Peer download destination" });
  fireEvent.input(destination, { target: { value: "Media" } });
  fireEvent.click(panel.getByRole("checkbox", { name: "Add stopped" }));
  click("Queue selected (3)");
  await waitFor(() => expect(send).toHaveBeenCalledTimes(2));
  categories(["Other"]);
  release();
  const retry = await screen.findByRole("button", { name: "Retry unresolved (1)" });
  expect(retry).toBeDisabled();
  const outcomes = screen.getByRole("list", { name: "File outcomes" });
  expect(outcomes.children[0]).toHaveTextContent("Queued · Media");
  expect(outcomes.children[1]).toHaveTextContent("Already in downloads");
  expect(outcomes.children[2]).toHaveTextContent("Failed");
  const choose = screen.getByRole("combobox", { name: "Retry destination" });
  expect(choose).toHaveValue("Media");
  fireEvent.input(choose, { target: { value: "Other" } });
  fireEvent.click(retry);
  expect(await screen.findByText(/2 newly queued/)).toBeVisible();
  expect(send.mock.calls).toEqual([0, 1, 2, 2].map((id, i) => ["downloads", {
    source: { type: "content", hash: file(id).fileHash, name: file(id).displayName, sizeBytes: file(id).sizeBytes },
    intent: "stopped", category: i === 3 ? "Other" : "Media", redownload: false,
  }, expect.any(AbortSignal)]));
  const finalRows = screen.getByRole("list", { name: "File outcomes" }).children;
  expect(finalRows[0]).toHaveTextContent("Queued · Media");
  expect(finalRows[2]).toHaveTextContent("Queued · Other");
});

it("keeps exact stopped requests and outcomes across navigation, checks a lost reply and retries only unresolved work", async () => {
  const { click, select, panel, send, pages, navigate } = await browse(6);
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
  let release!: () => void;
  send.mockImplementationOnce(() => new Promise(resolve => { release = () => resolve(reply(0)); }))
    .mockResolvedValueOnce(reply(1, 200))
    .mockRejectedValueOnce(choice())
    .mockRejectedValueOnce(new RestError("Bad request", 400))
    .mockRejectedValueOnce(new RestError("Lost reply", 503, "PERSISTENCE_BUSY", {}, "uncertain"))
    .mockResolvedValueOnce(reply(3))
    .mockResolvedValueOnce(reply(5));
  for (let i = 0; i < 6; i++) fireEvent.click(await select(i));
  click("Review selected files");
  expect(panel.getByRole("list", { name: "Selected peer files" }).children).toHaveLength(6);
  const stopped = panel.getByRole("checkbox", { name: "Add stopped" });
  fireEvent.click(stopped);
  fireEvent.input(panel.getByRole("combobox", { name: "Peer download destination" }), { target: { value: "Media" } });
  click("Queue selected (6)");
  fireEvent.click(stopped);
  expect(send).toHaveBeenCalledOnce();
  navigate();
  release();
  const outcomes = await screen.findByRole("list", { name: "File outcomes" });
  expect(screen.getByRole("region", { name: "Peer download results" })).toHaveTextContent(/192\.0\.2\.20:4662.*Saved.*Stopped/);
  const statuses = ["Queued", "Already in downloads", "Skipped", "Failed", "Check downloads", "Not attempted"];
  statuses.forEach((status, i) => {
    expect(outcomes.children[i]).toHaveTextContent(file(i).fileHash);
    expect(outcomes.children[i]).toHaveTextContent(status);
  });
  expect(confirm).toHaveBeenCalledOnce();
  expect(confirm).toHaveBeenCalledWith(expect.stringContaining("File 2.bin"));
  expect(screen.queryByRole("button", { name: /Retry unresolved/ })).not.toBeInTheDocument();
  pages.mockRejectedValueOnce(new Error("Read failed"))
    .mockResolvedValueOnce({ data: [job(1)], meta: { ...meta, hasMore: true, nextCursor: "more" } })
    .mockResolvedValueOnce({ data: [job(4)], meta });
  fireEvent.click(screen.getByRole("button", { name: "Check downloads" }));
  expect(await screen.findByText("Read failed")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Check downloads" }));
  fireEvent.click(await screen.findByRole("button", { name: "Check more downloads" }));
  const retry = await screen.findByRole("button", { name: "Retry unresolved (2)" });
  expect(send).toHaveBeenCalledTimes(5);
  expect(pages.mock.calls.slice(-3).map(([path]) => path)).toEqual([
    "downloads?view=all&limit=200", "downloads?view=all&limit=200", "downloads?view=all&limit=200&cursor=more",
  ]);
  fireEvent.click(retry);
  expect(await screen.findByText(/3 newly queued/)).toBeVisible();
  expect(send.mock.calls).toEqual([0, 1, 2, 3, 4, 3, 5].map(id => ["downloads", {
    source: { type: "content", hash: file(id).fileHash, name: file(id).displayName, sizeBytes: file(id).sizeBytes },
    intent: "stopped", category: "Media", redownload: false,
  }, expect.any(AbortSignal)]));
});

it("checks an absent job before retrying, then requires a fresh redownload decision", async () => {
  const { send, pages, click, select } = await browse(1);
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
  send.mockRejectedValueOnce(new Error("Disconnected"))
    .mockRejectedValueOnce(choice())
    .mockResolvedValueOnce(reply(0));
  fireEvent.click(await select(0));
  click("Queue selected (1)");
  pages.mockResolvedValueOnce({ data: [], meta });
  fireEvent.click(await screen.findByRole("button", { name: "Check downloads" }));
  const retry = await screen.findByRole("button", { name: "Retry unresolved (1)" });
  expect(send).toHaveBeenCalledOnce();
  fireEvent.click(retry);
  expect(await screen.findByText("Queued")).toBeVisible();
  expect(confirm).toHaveBeenCalledOnce();
  expect(send.mock.calls).toEqual([false, false, true].map(redownload => ["downloads", {
    source: { type: "content", hash: file(0).fileHash, name: file(0).displayName, sizeBytes: 1 },
    intent: "started", category: null, redownload,
  }, expect.any(AbortSignal)]));
});

it("cancels the session before a late choice can prompt or post the next row", async () => {
  const { session, send, select, click } = await browse(2);
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
  let reject!: (error: Error) => void;
  send.mockImplementationOnce(() => new Promise((_, fail) => { reject = fail; }));
  fireEvent.click(await select(0));
  fireEvent.click(await select(1));
  click("Queue selected (2)");
  await act(async () => {
    session.abort();
    reject(choice());
  });
  expect(send.mock.calls[0][2]?.aborted).toBe(true);
  expect(send).toHaveBeenCalledOnce();
  expect(confirm).not.toHaveBeenCalled();
  expect(screen.queryByRole("region", { name: "Peer download results" })).not.toBeInTheDocument();
});

it("bounds selections across pages and always allows clearing them", async () => {
  const { panel, click, select, send } = await browse(PEER_SELECTION_LIMIT + 1);
  for (let i = 0; i < PEER_SELECTION_LIMIT; i += 100) {
    const table = (await select(i)).closest("table")!;
    act(() => table.querySelectorAll<HTMLInputElement>('input[type="checkbox"]').forEach(input => input.click()));
    click("Next");
  }
  expect(await select(PEER_SELECTION_LIMIT)).toBeDisabled();
  expect(panel.getByText(/Selection limit reached/)).toBeVisible();
  click("Clear selection");
  expect(await select(PEER_SELECTION_LIMIT)).toBeEnabled();
  expect(send).not.toHaveBeenCalled();
});

it("holds the live identifier through a switch to saved files without assigning it to the saved list", async () => {
  const { click, select, send, panel } = await browse(3);
  click("Browse now");
  fireEvent.click(await select(0));
  fireEvent.click(await select(1));
  let release!: () => void;
  send.mockImplementationOnce(() => new Promise(resolve => { release = () => resolve(reply(0)); }))
    .mockResolvedValueOnce(reply(1))
    .mockResolvedValueOnce(reply(0, 200));
  click("Queue selected (2)");
  click("View last saved list");
  expect(await select(0)).not.toBeChecked();
  release();
  expect(await screen.findByText(/2 newly queued/)).toBeVisible();
  expect(screen.getByRole("region", { name: "Peer download results" })).toHaveTextContent("Live list 7");
  fireEvent.click(await select(0));
  expect(panel.getByRole("button", { name: "Queue selected (1)" })).toBeEnabled();
  click("Queue selected (1)");
  expect(await screen.findByText("Already in downloads")).toBeVisible();
  const content = (id: number) => ({ hash: file(id).fileHash, name: file(id).displayName, sizeBytes: file(id).sizeBytes });
  expect(send.mock.calls).toEqual([
    { type: "peer-browse", browseId: "7", ...content(0) },
    { type: "peer-browse", browseId: "7", ...content(1) },
    { type: "content", ...content(0) },
  ].map(source => ["downloads", { source, intent: "started", category: null, redownload: false }, expect.any(AbortSignal)]));
});
