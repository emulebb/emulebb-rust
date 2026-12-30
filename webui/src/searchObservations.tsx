import { createPortal } from "preact/compat";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { type CursorPage, type RestClient, type SearchObservation, type SearchResult } from "./api";
import { TableScroll } from "./components";
import { SearchLocalDetails } from "./searchLocalEvidence";
import { corroboratedNameDisagreement } from "./searchNameAdvisory";

function observationPath(session: string, claim: string) {
  return `searches/${session}/results/${claim}/observations`;
}

export function ReportedNameTooltip(props: {
  client: RestClient; session?: string; claim: string; name: string;
}) {
  const id = useId();
  const [preview, setPreview] = useState<{ anchor: HTMLElement; rect: DOMRect } | null>(null);
  const anchor = preview?.anchor;
  const show = (element: HTMLElement) => setPreview({ anchor: element, rect: element.getBoundingClientRect() });
  const [page, setPage] = useState<CursorPage<SearchObservation> | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!anchor || !props.session) return;
    const controller = new AbortController();
    const dismiss = () => setPreview(null);
    const onScroll = (event: Event) => {
      // Keyboard focus can scroll a table before the first response arrives.
      // Move the fixed portal without restarting the observations request.
      if (document.activeElement !== anchor) return dismiss();
      if (event.target instanceof Node && !event.target.contains(anchor)) return;
      const rect = anchor.getBoundingClientRect();
      const clip = anchor.closest(".table-wrap")?.getBoundingClientRect();
      const outsideViewport = rect.bottom <= 0 || rect.top >= window.innerHeight ||
        rect.right <= 0 || rect.left >= window.innerWidth;
      const outsideTable = clip && (rect.bottom <= clip.top || rect.top >= clip.bottom ||
        rect.right <= clip.left || rect.left >= clip.right);
      if (outsideViewport || outsideTable) return dismiss();
      setPreview({ anchor, rect });
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") dismiss();
    };
    setPage(null);
    setFailed(false);
    void props.client.getPage<SearchObservation>(
      `${observationPath(props.session, props.claim)}?limit=50`, controller.signal
    ).then((value) => {
      if (!controller.signal.aborted) setPage(value);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    });
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", dismiss);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      controller.abort();
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", dismiss);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [anchor, props.client, props.session, props.claim]);

  if (!props.session) return <strong>{props.name}</strong>;
  const rect = preview?.rect;
  const names = [...new Set(page?.data.map((row) => row.rawName).filter((name): name is string => Boolean(name?.trim())))];
  const width = Math.min(360, window.innerWidth - 16);
  const above = rect && rect.bottom > window.innerHeight / 2;
  return <><strong tabIndex={0} aria-describedby={anchor ? id : undefined}
    onFocus={(event) => {
      // WHY: The page can smooth-scroll to an offscreen name even when the table fits.
      // Reveal it before measuring so intermediate scroll events cannot dismiss the preview.
      event.currentTarget.scrollIntoView?.({ block: "nearest", inline: "nearest", behavior: "instant" });
      show(event.currentTarget);
    }}
    onBlur={() => setPreview(null)}
    onMouseEnter={(event) => show(event.currentTarget)}
    onMouseLeave={(event) => {
      const tooltip = document.getElementById(id);
      if (event.relatedTarget instanceof Node && tooltip?.contains(event.relatedTarget)) return;
      if (document.activeElement !== event.currentTarget) setPreview(null);
    }}>
    {props.name}</strong>
    {rect && createPortal(
      <div id={id} role="tooltip" class="reported-name-tooltip" style={{
        width,
        left: Math.max(8, Math.min(rect.left, window.innerWidth - width - 8)),
        ...(above ? { bottom: window.innerHeight - rect.top } : { top: rect.bottom })
      }} onMouseLeave={(event) => {
        if (event.relatedTarget instanceof Node && anchor?.contains(event.relatedTarget)) return;
        if (document.activeElement !== anchor) setPreview(null);
      }}>
        <strong>Reported file names</strong>
        {failed ? <div>Could not load reported names.</div> : !page ? <div>Loading…</div> :
          names.length > 0 ? <ul>{names.slice(0, 6).map((name) => <li key={name}>{name}</li>)}</ul> :
            <div>No names reported.</div>}
        {(names.length > 6 || page?.meta.hasMore) && <div>Open Details to see more.</div>}
      </div>,
      document.body
    )}
  </>;
}

/** One selected result and one bounded provenance page; no accumulated row cache. */
export function SearchObservations(props: {
  client: RestClient; session: string; claim: string; close: () => void;
}) {
  const [scope, setScope] = useState<"membership" | "notes">("membership");
  const isNotes = scope === "notes";
  const [cursor, setCursor] = useState<string | null>(null);
  const [page, setPage] = useState<CursorPage<SearchObservation> | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [detailError, setDetailError] = useState(false);
  const [advisory, setAdvisory] = useState<{ key: string; names: [string, string] | null } | null>(null);
  const observationRequest = useRef<AbortController | null>(null);
  const resultKey = `${props.session}:${props.claim}`;
  useEffect(() => {
    const controller = new AbortController();
    setResult(null);
    setDetailError(false);
    void props.client.get<SearchResult>(`searches/${props.session}/results/${props.claim}`, controller.signal)
      .then((value) => { if (!controller.signal.aborted) setResult(value); })
      .catch(() => { if (!controller.signal.aborted) setDetailError(true); });
    return () => controller.abort();
  }, [props.client, props.session, props.claim, retry]);
  useEffect(() => {
    const controller = new AbortController();
    observationRequest.current = controller;
    const { signal } = controller;
    setLoading(true);
    setError("");
    setPage(null);
    const query = new URLSearchParams({ limit: "50" });
    if (isNotes) query.set("scope", "notes");
    if (cursor) query.set("cursor", cursor);
    void props.client.getPage<SearchObservation>(
      `${observationPath(props.session, props.claim)}?${query}`, signal
    ).then((value) => {
      if (signal.aborted) return;
      setPage(value);
      if (!isNotes && !cursor) setAdvisory((previous) => previous?.key === resultKey
        ? previous : { key: resultKey, names: corroboratedNameDisagreement(value.data) });
    })
      .catch((failure: unknown) => { if (!signal.aborted) setError(failure instanceof Error ? failure.message : String(failure)); })
      .finally(() => { if (!signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [props.client, props.session, props.claim, isNotes, cursor, retry, resultKey]);

  const selectScope = (next: typeof scope) => {
    if (next === scope) return;
    observationRequest.current?.abort();
    setScope(next);
    setCursor(null);
    setPage(null);
    setError("");
  };

  return <section class="card" aria-label="Search result observations">
    <div class="form-row">
      <h3>Result details</h3>
      <button class="btn" type="button" onClick={props.close}>Close observations</button>
    </div>
    {result && <SearchLocalDetails client={props.client} local={result.local} />}
    <div class="form-row" role="group" aria-label="Observation scope">
      <button class="btn" type="button" aria-pressed={!isNotes}
        onClick={() => selectScope("membership")}>Search observations</button>
      <button class="btn" type="button" aria-pressed={isNotes}
        onClick={() => selectScope("notes")}>Kad notes</button>
    </div>
    {!isNotes && advisory?.key === resultKey && advisory.names && <div>
      <p>Different filenames reported in these observations.</p>
      <ul>{advisory.names.map((name) => <li class="text-break" key={name}>{name}</li>)}</ul>
    </div>}
    {detailError && <p>Local evidence unavailable. <button class="btn" type="button"
      onClick={() => setRetry((value) => value + 1)}>Retry details</button></p>}
    {loading && <p role="status">{isNotes ? "Loading Kad notes…" : "Loading observations…"}</p>}
    {error && <p role="alert">{error} <button class="btn" type="button" onClick={() => setRetry((value) => value + 1)}>Retry observations</button></p>}
    {page && <>
      <TableScroll label={isNotes ? "Kad notes" : "Search observations"}><table class="table table-vcenter card-table">
        <thead><tr><th>Reporter</th><th>Reported name</th>
          {isNotes ? <th>Rating</th> : <><th>Sources</th><th>Complete sources</th></>}
          <th>Last seen</th></tr></thead>
        <tbody>{page.data.map((row) => <tr key={row.id}>
          <td>{row.origin}<br />{row.reporterEndpoint ?? "Unknown reporter"}</td>
          <td>{row.rawName ?? "Unreported"}
            {isNotes && row.comment && <div class="text-break">{row.comment}</div>}
            <details><summary>Reported metadata</summary><dl>
              <dt>Size</dt><dd>{row.sizeBytes === null ? "Unknown" : `${BigInt(row.sizeBytes).toLocaleString()} bytes`}</dd>
              <dt>Type</dt><dd>{row.fileType ?? "Unreported"}</dd>
              <dt>Artist</dt><dd>{row.media.artist ?? "Unreported"}</dd>
              <dt>Album</dt><dd>{row.media.album ?? "Unreported"}</dd>
              <dt>Title</dt><dd>{row.media.title ?? "Unreported"}</dd>
              <dt>Codec</dt><dd>{row.media.codec ?? "Unreported"}</dd>
              <dt>Duration</dt><dd>{row.media.lengthSeconds === null ? "Unreported" : `${row.media.lengthSeconds} seconds`}</dd>
              <dt>Bitrate</dt><dd>{row.media.bitrateKbps === null ? "Unreported" : `${row.media.bitrateKbps} kbps`}</dd>
              {!isNotes && <><dt>Rating</dt><dd>{row.rating === null ? "Unreported" : `${row.rating}/5`}</dd>
                <dt>Remote comment</dt><dd>{row.comment ?? "Unreported"}</dd></>}
              <dt>Note publisher</dt><dd>{row.publisherId ?? "Unreported"}</dd>
              <dt>AICH</dt><dd>{row.aichHash ?? "Unreported"}</dd>
              <dt>Directory</dt><dd>{row.directory ?? "Unreported"}</dd>
              <dt>Reported complete</dt><dd>{row.complete === null ? "Unreported" : row.complete ? "Yes" : "No"}</dd>
              <dt>Source client ID</dt><dd>{row.sourceClientId ?? "Unreported"}</dd>
              <dt>Source client port</dt><dd>{row.sourceClientPort ?? "Unreported"}</dd>
              <dt>{isNotes ? "Times received for this file claim" : "Occurrences in this search"}</dt><dd>{row.observationCount}</dd>
            </dl></details>
          </td>
          {isNotes ? <td>{row.rating === null ? "Unreported" : `${row.rating}/5`}</td>
            : <><td>{row.sources ?? "Unknown"}</td><td>{row.completeSources ?? "Unknown"}</td></>}
          <td>{new Date(row.lastSeenAt * 1000).toLocaleString()}</td>
        </tr>)}</tbody>
      </table></TableScroll>
      {page.data.length === 0 && <p>{isNotes ? "No Kad notes for this file claim." : "No observations."}</p>}
      <div class="form-row" aria-label="Observation pages">
        <button class="btn" type="button" disabled={!cursor || loading} onClick={() => setCursor(null)}>First observations page</button>
        <button class="btn" type="button" disabled={!page.meta.hasMore || loading} onClick={() => setCursor(page.meta.nextCursor)}>Next observations page</button>
      </div>
    </>}
  </section>;
}
