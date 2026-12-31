import { createContext, type ComponentChildren } from "preact";
import { useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { type DownloadSummary, type PeerBrowsePage, RestClient, RestError } from "./api";
import { createDownloadWithChoice, OperationCancelledError } from "./downloadChoice";
import { errorMessage, formatBytes } from "./format";
import { DownloadDestination, missingDestination } from "./components";

export const PEER_SELECTION_LIMIT = 200;
export type BrowseSelection = Readonly<Pick<PeerBrowsePage["files"][number], "fileHash" | "displayName" | "sizeBytes">>;
type Intent = DownloadSummary["intent"];
type Outcome = "Queued" | "Already in downloads" | "Skipped" | "Failed" | "Not attempted" | "Saved" | "Check downloads";
type Row = { file: BrowseSelection; status: Outcome; message?: string; queuedIn?: string };
type Listing = { peer: string } & ({ browseId: string; savedAt?: never } | { savedAt: number; browseId?: never });
type Choices = { intent: Intent; category: string };
type Batch = Listing & Choices & { rows: Row[]; cursor?: string };

type Queue = {
  ready: boolean;
  categories: readonly string[];
  setBrowsing: (open: boolean) => void;
  submit: (listing: Listing, choices: Choices, files: readonly BrowseSelection[]) => boolean;
};

export const PeerDownloadQueue = createContext<Queue | null>(null);

function origin(listing: Listing) {
  const label = listing.savedAt === undefined ? `Live list ${listing.browseId}` : `Saved ${new Date(listing.savedAt * 1000).toLocaleString()}`;
  return `${listing.peer} · ${label}`;
}

function matches(job: DownloadSummary, file: BrowseSelection) {
  return job.hash.toLowerCase() === file.fileHash.toLowerCase()
    && (job.sizeBytes === null || job.sizeBytes === file.sizeBytes);
}

function summary(rows: Row[]) {
  const count = (status: Outcome) => rows.filter(row => row.status === status).length;
  const other: Outcome[] = ["Already in downloads", "Skipped", "Saved", "Failed", "Not attempted", "Check downloads"];
  return [`${count("Queued")} newly queued`, ...other.filter(count).map(status => `${count(status)} ${status.toLowerCase()}`)].join(" · ");
}

type BrowseSource = { hash: string; name: string; sizeBytes: number }
  & ({ type: "content" } | { type: "peer-browse"; browseId: string });

function sourceFor(listing: Listing, file: BrowseSelection): BrowseSource {
  const content = { hash: file.fileHash, name: file.displayName, sizeBytes: file.sizeBytes };
  // Only the daemon can establish whether a live reference is still eligible.
  return listing.browseId === undefined ? { type: "content", ...content }
    : { type: "peer-browse", browseId: listing.browseId, ...content };
}

function retryable(row: Row) {
  return row.status === "Failed" || row.status === "Not attempted";
}

async function submit(client: RestClient, batch: Batch, signal: AbortSignal, stop: () => boolean) {
  const rows = [...batch.rows];
  for (const [index, { file }] of rows.entries()) {
    if (signal.aborted || stop()) break;
    if (!retryable(rows[index])) continue;
    try {
      const reply = await createDownloadWithChoice((redownload) => client.postWithStatus<DownloadSummary>("downloads", {
        source: sourceFor(batch, file),
        intent: batch.intent, category: batch.category || null, redownload,
      }, signal), signal, `${origin(batch)}\n${file.displayName} (${formatBytes(file.sizeBytes)})`);
      if (![200, 201].includes(reply.status) || !matches(reply.data, file)) {
        throw new Error("Download reply did not match the selected file.");
      }
      rows[index] = reply.status === 201 ? { file, status: "Queued", queuedIn: batch.category }
        : { file, status: "Already in downloads" };
    } catch (caught) {
      if (signal.aborted) break;
      if (caught instanceof OperationCancelledError) {
        rows[index] = { file, status: "Skipped", message: "Redownload declined" };
        continue;
      }
      const rest = caught instanceof RestError ? caught : null;
      const message = errorMessage(caught).slice(0, 400);
      if (rest?.recovery === "committed") rows[index] = { file, status: "Saved", message };
      else if (!rest || rest.recovery === "uncertain" || rest.status >= 500) {
        rows[index] = { file, status: "Check downloads", message };
        break;
      } else rows[index] = { file, status: "Failed", message };
      if (!rest || ![400, 409, 413, 422].includes(rest.status)) break;
    }
  }
  return { ...batch, rows };
}

// Only one write can be uncertain. Read one bounded page per operator action.
// A failed or incomplete read never makes a lost reply safe to resubmit.
async function check(client: RestClient, batch: Batch, signal: AbortSignal): Promise<Batch> {
  const rows = [...batch.rows];
  const index = rows.findIndex(row => row.status === "Check downloads");
  const { file } = rows[index];
  const query = new URLSearchParams({ view: "all", limit: "200" });
  if (batch.cursor) query.set("cursor", batch.cursor);
  try {
    const page = await client.getPage<DownloadSummary>(`downloads?${query}`, signal);
    if (page.data.some(job => matches(job, file))) {
      rows[index] = { file, status: "Already in downloads", message: "Confirmed after rechecking" };
    } else if (page.meta.hasMore && page.meta.nextCursor && page.meta.nextCursor !== batch.cursor) {
      rows[index] = { file, status: "Check downloads", message: "More downloads to check" };
      return { ...batch, rows, cursor: page.meta.nextCursor };
    } else if (page.meta.hasMore === false && page.meta.nextCursor === null) {
      rows[index] = { file, status: "Failed", message: "No matching download found. Retry if needed." };
    } else throw new Error("Incomplete download page. Check again.");
  } catch (caught) {
    rows[index] = { file, status: "Check downloads", message: errorMessage(caught).slice(0, 400) };
  }
  return { ...batch, rows, cursor: undefined };
}

export function PeerDownloadFile({ file }: { file: BrowseSelection }) {
  return <><bdi>{file.displayName}</bdi> · {formatBytes(file.sizeBytes)} · <code>{file.fileHash}</code></>;
}

/** One in-memory batch per authenticated session, independent of the active
 * peer, listing, page, or tab. Never store results or peer claims on disk. */
export function PeerDownloads(props: {
  client: RestClient; session: AbortSignal; children: ComponentChildren;
  categories: readonly string[]; onCategoryDemand?: (needed: boolean) => void;
}) {
  const [browsing, setBrowsing] = useState(false);
  const [batch, setBatch] = useState<Batch | null>(null);
  const [running, setRunning] = useState<"" | "Queueing files" | "Checking downloads" | "Stopping after the current file">("");
  const busy = useRef(false);
  const stop = useRef(false);
  const controller = useMemo(() => new AbortController(), [props.session, props.client]);
  const { signal } = controller;
  useLayoutEffect(() => {
    const reset = () => {
      controller.abort();
      busy.current = false;
      setRunning("");
      setBatch(null);
    };
    if (props.session.aborted) reset();
    props.session.addEventListener("abort", reset);
    return () => {
      props.session.removeEventListener("abort", reset);
      controller.abort();
    };
  }, [controller, props.session]);

  const uncertain = batch?.rows.some(row => row.status === "Check downloads");
  const retry = batch?.rows.filter(retryable).length ?? 0;
  const ready = !running && !uncertain && !retry && !signal.aborted;
  const canRetry = !running && !uncertain && retry > 0;
  const categoryDemand = browsing || canRetry;
  const { onCategoryDemand } = props;
  useLayoutEffect(() => {
    if (!categoryDemand) return;
    onCategoryDemand?.(true);
    return () => onCategoryDemand?.(false);
  }, [categoryDemand, onCategoryDemand]);
  const run = (request: Batch, checking = false) => {
    if (busy.current || signal.aborted) return false;
    busy.current = true;
    stop.current = false;
    setRunning(checking ? "Checking downloads" : "Queueing files");
    setBatch(request);
    const work = checking ? check(props.client, request, signal)
      : submit(props.client, request, signal, () => stop.current);
    void work.then(result => {
      if (signal.aborted) return;
      setBatch(result);
      busy.current = false;
      setRunning("");
    });
    return true;
  };

  return <PeerDownloadQueue.Provider value={{
    ready, categories: props.categories, setBrowsing,
    submit: (listing, choices, files) => ready && files.length > 0 && files.length <= PEER_SELECTION_LIMIT
      && !missingDestination(props.categories, choices.category)
      && run({ ...listing, ...choices, rows: files.map(file => ({ file, status: "Not attempted" })) }),
  }}>
    {batch && <section class="panel card peer-downloads" aria-label="Peer download results">
      <h2>Peer downloads</h2>
      <p><bdi>{origin(batch)}</bdi> · {batch.intent === "stopped" ? "Stopped" : "Started"}</p>
      <p role="status">{running || summary(batch.rows)}</p>
      {!running && <ol class="peer-download-files" aria-label="File outcomes" tabIndex={0}>
        {batch.rows.map(({ file, status, message, queuedIn }) => <li key={`${file.fileHash}:${file.sizeBytes}`}>
          <PeerDownloadFile file={file} /> · <strong>{status}</strong>
            {queuedIn !== undefined && <> · <bdi>{queuedIn || "Uncategorized"}</bdi></>}
            {message && <> · <bdi>{message}</bdi></>}
        </li>)}
      </ol>}
      <div class="row-actions">
        {running === "Queueing files" && <button class="btn" type="button" onClick={() => {
          stop.current = true;
          setRunning("Stopping after the current file");
        }}>Stop after current file</button>}
        {!running && uncertain && <button class="btn" type="button" onClick={() => run(batch, true)}>
          {batch.cursor ? "Check more downloads" : "Check downloads"}
        </button>}
        {canRetry && <>
          <DownloadDestination label="Retry destination" categories={props.categories} value={batch.category}
            onChange={category => setBatch({ ...batch, category })} />
          <button class="btn" type="button" disabled={missingDestination(props.categories, batch.category)}
            onClick={() => run(batch)}>Retry unresolved ({retry})</button>
        </>}
        {!running && <button class="btn" type="button" onClick={() => setBatch(null)}>Dismiss results</button>}
      </div>
    </section>}
    {props.children}
  </PeerDownloadQueue.Provider>;
}
