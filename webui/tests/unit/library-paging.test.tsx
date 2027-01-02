import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, expect, it, vi } from "vitest";
import { CURSOR_EXPIRED, RestClient, RestError, type CursorPage, type LibraryFile } from "../../src/api";
import { LibraryView } from "../../src/libraryFiles";

afterEach(() => vi.restoreAllMocks());

function file(hashDigit: string, displayName: string): LibraryFile {
  return {
    hash: hashDigit.repeat(32), displayName, sizeBytes: 512, present: true, sharingEnabled: true,
    sessionUploadedBytes: 0, sessionUploadRequests: 0, sessionAcceptedUploads: 0,
    lifetimeUploadedBytes: 0, lifetimeUploadRequests: 0, lifetimeAcceptedUploads: 0,
    lastUploadRequestedAt: null, lastUploadedAt: null
  };
}

function page<T>(data: T[], nextCursor: string | null = null): CursorPage<T> {
  return { data, meta: { apiVersion: "v1", nextCursor, hasMore: nextCursor !== null } };
}

const run = async (operation: () => Promise<unknown>) => { await operation(); };
const filePagePath = "library/files?";

it("counts exact matches only on demand with the committed filters independent of paging", async () => {
  const client = new RestClient();
  vi.spyOn(client, "get").mockImplementation(() => new Promise(() => {}));
  const pages = vi.spyOn(client, "getPage").mockImplementation(async (path) => {
    if (path.startsWith("library/roots?")) return page([{ id: "root-a", path: "/share" }]);
    if (!path.startsWith(filePagePath)) return page([]);
    const params = new URLSearchParams(path.slice(filePagePath.length));
    if (params.has("countTotal")) return { ...page([]), meta: { ...page([]).meta, total: 0 } };
    return params.has("cursor") ? page([file("2", "Beta")]) : page([file("1", "Alpha")], "page-two");
  });
  render(<LibraryView client={client} run={run} />);
  await screen.findByRole("button", { name: "Alpha" });
  const query = screen.getByLabelText("Search filename");
  const tag = screen.getByLabelText("Tag");
  fireEvent.input(query, { target: { value: "book" } });
  fireEvent.input(tag, { target: { value: "reading" } });
  fireEvent.click(screen.getByRole("button", { name: "Search" }));
  fireEvent.input(screen.getByLabelText("View"), { target: { value: "shared" } });
  fireEvent.input(screen.getByLabelText("Root"), { target: { value: "root-a" } });
  fireEvent.input(screen.getByLabelText("Sharing"), { target: { value: "true" } });
  await screen.findByRole("button", { name: "Alpha" });
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("button", { name: "Beta" });
  fireEvent.input(query, { target: { value: "draft" } });
  fireEvent.input(tag, { target: { value: "draft-tag" } });

  const fileRequests = () => pages.mock.calls.filter(([path]) => path.startsWith(filePagePath))
    .map(([path]) => Object.fromEntries(new URLSearchParams(path.slice(filePagePath.length))));
  const membership = { view: "shared", q: "book", tag: "reading", rootId: "root-a", sharingEnabled: "true" };
  expect(fileRequests().every((params) => params.countTotal === undefined)).toBe(true);
  expect(fileRequests().at(-1)).toEqual({
    ...membership, cursor: "page-two", limit: "100", sort: "displayName", order: "asc"
  });

  fireEvent.click(screen.getByRole("button", { name: "Count matching files" }));
  await screen.findByText(/0 matches as of/);
  expect(fileRequests().at(-1)).toEqual({ ...membership, limit: "1", countTotal: "true" });
  expect(screen.getByRole("button", { name: "Beta" })).toBeInTheDocument();
});

it("retries only confirmed failures and retains committed and ambiguous sharing outcomes", async () => {
  const client = new RestClient();
  const rows = ["A", "B", "C", "D", "E"].map((name, i) => file(String(i), name));
  const hashes = rows.map(({ hash }) => hash);
  vi.spyOn(client, "get").mockImplementation(() => new Promise(() => {}));
  vi.spyOn(client, "getPage").mockImplementation(async (path) => path.startsWith(filePagePath) ? page(rows) : page([]));
  const post = vi.spyOn(client, "post").mockResolvedValueOnce([
    { hash: hashes[0], status: "accepted", httpStatus: 200 },
    { hash: hashes[1], status: "unchanged", httpStatus: 200 },
    { hash: hashes[2], status: "failed", httpStatus: 503,
      error: { code: "PERSISTENCE_COMMITTED", message: "Publication failed", details: { committed: true } } },
    { hash: hashes[3], status: "failed", httpStatus: 503,
      error: { code: "PERSISTENCE_UNAVAILABLE", message: "Commit unknown", details: {} } },
    { hash: hashes[4], status: "failed", httpStatus: 503,
      error: { code: "PERSISTENCE_CLOSING", message: "Closing", details: {} } }
  ]).mockResolvedValueOnce([{ hash: hashes[4], status: "accepted", httpStatus: 200 }]);
  render(<LibraryView client={client} run={run} />);
  await screen.findByRole("button", { name: "A" });
  fireEvent.click(screen.getByRole("button", { name: "Select page" }));
  fireEvent.click(screen.getByRole("button", { name: "Disable sharing for selected" }));
  const retry = await screen.findByRole("button", { name: "Retry failed (1)" });
  await waitFor(() => expect(retry).toBeEnabled());
  expect(post).toHaveBeenCalledExactlyOnceWith("library/files/sharing", { hashes, enabled: false }, expect.any(AbortSignal));
  expect(screen.getByText(/Saved\. Publication failed/)).toBeVisible();
  expect(screen.getByText(/Commit unknown.*Check the current state/)).toBeVisible();
  fireEvent.click(retry);
  await waitFor(() => expect(screen.queryByRole("button", { name: /Retry failed/ })).toBeNull());
  expect(post).toHaveBeenCalledTimes(2);
  expect(post).toHaveBeenLastCalledWith("library/files/sharing", { hashes: [hashes[4]], enabled: false }, expect.any(AbortSignal));
  expect(screen.getByText(/Commit unknown/)).toBeVisible();
  expect(screen.getByText(/2 of 5 need review/)).toBeVisible();
});

it("bounds sharing selection and clears it when paging the filtered root", async () => {
  const client = new RestClient();
  const files = Array.from({ length: 101 }, (_, i) => ({
    ...file("1", `File ${i}`), hash: i.toString(16).padStart(32, "0")
  }));
  vi.spyOn(client, "get").mockImplementation(() => new Promise(() => {}));
  const pages = vi.spyOn(client, "getPage").mockImplementation(async (path) => {
    if (!path.startsWith(filePagePath)) return page([]);
    return path.includes("cursor=") ? page([file("a", "Next file")]) : page(files, "next");
  });
  render(<LibraryView client={client} run={run} rootId="19" />);
  fireEvent.input(screen.getByLabelText("Page size"), { target: { value: "200" } });
  fireEvent.click(await screen.findByRole("button", { name: "Select first 100" }));
  const last = screen.getByLabelText("Select File 100 for sharing");
  expect(last).toBeDisabled();
  fireEvent.click(screen.getByLabelText("Select File 0 for sharing"));
  expect(last).toBeEnabled();
  fireEvent.click(last);
  expect(screen.getByText("100 of 100 selected")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("button", { name: "Next file" });
  expect(screen.getByText("0 of 100 selected")).toBeVisible();
  expect(pages.mock.calls.filter(([path]) => path.startsWith(filePagePath))
    .every(([path]) => path.includes("view=allKnown&rootId=19") && !path.includes("countTotal"))).toBe(true);
});

it("keeps an uncertain sharing result through cursor expiry and never replays it", async () => {
  const client = new RestClient();
  const alpha = file("1", "Alpha");
  const beta = file("2", "Beta");
  vi.spyOn(client, "get").mockImplementation(() => new Promise(() => {}));
  const post = vi.spyOn(client, "post").mockResolvedValue([]);
  vi.spyOn(client, "getPage").mockImplementation(async (path) => {
    if (!path.startsWith(filePagePath)) return page([]);
    if (!path.includes("cursor=")) return page([alpha], "next");
    if (post.mock.calls.length) throw new RestError("Expired", 409, CURSOR_EXPIRED);
    return page([beta]);
  });
  render(<LibraryView client={client} run={run} />);
  await screen.findByRole("button", { name: "Alpha" });
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  fireEvent.click(await screen.findByLabelText("Select Beta for sharing"));
  fireEvent.click(screen.getByRole("button", { name: "Disable sharing for selected" }));
  await screen.findByRole("button", { name: "Alpha" });
  expect(screen.getByText(/Incomplete sharing response.*Check sharing/)).toBeVisible();
  expect(screen.queryByRole("button", { name: /Retry failed/ })).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("keeps a failed refresh's last successful page and clears selection across filter scopes", async () => {
  const client = new RestClient();
  vi.spyOn(client, "get").mockImplementation(() => new Promise(() => {}));
  const alpha = file("1", "Alpha");
  const beta = file("2", "Beta");
  let presentReads = 0;
  let completeRefresh!: (value: CursorPage<LibraryFile>) => void;
  const refresh = new Promise<CursorPage<LibraryFile>>((resolve) => { completeRefresh = resolve; });
  let refreshingSignal: AbortSignal | undefined;
  vi.spyOn(client, "getPage").mockImplementation(async (path, signal) => {
    if (!path.startsWith(filePagePath)) return page([]);
    if (new URLSearchParams(path.slice(filePagePath.length)).get("view") === "unavailable") return page([beta]);
    presentReads += 1;
    if (presentReads === 1) return page([alpha]);
    if (presentReads === 2) throw new Error("Read temporarily failed");
    refreshingSignal = signal;
    return refresh;
  });
  render(<LibraryView client={client} run={run} />);
  await screen.findByRole("button", { name: "Alpha" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh page" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Showing the last successful page from");
  expect(screen.getByRole("button", { name: "Alpha" })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Retry page" }));
  expect(screen.getByRole("button", { name: "Alpha" })).toBeInTheDocument();
  fireEvent.input(screen.getByLabelText("View"), { target: { value: "unavailable" } });
  expect(screen.queryByRole("button", { name: "Alpha" })).not.toBeInTheDocument();
  await screen.findByRole("button", { name: "Beta" });
  expect(refreshingSignal?.aborted).toBe(true);

  await act(async () => { completeRefresh(page([alpha])); });
  expect(screen.getByRole("button", { name: "Beta" })).toBeInTheDocument();
  expect(screen.queryByText("Alpha")).not.toBeInTheDocument();
});
