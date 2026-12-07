import { act, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, expect, it, vi } from "vitest";
import { RestClient, type CursorPage, type LibraryFile } from "../../src/api";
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
