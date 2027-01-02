import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { Clipboard, Info, Save, Search, SlidersHorizontal } from "lucide-preact";
import { CURSOR_EXPIRED, RestError, type CursorPage, type LibraryFile, type LibraryFileDetail, type LibraryRoot, type RestClient } from "./api";
import { EmptyRow, PhoneRowActionButton, PhoneRowActions, StatusPill, TableScroll } from "./components";
import { errorMessage, formatBytes } from "./format";
import { FileTags } from "./libraryTags";
import { LibraryLocations } from "./libraryLocations";
import { useLibrarySharing } from "./librarySharing";
import { pathForRoute } from "./routes";
import { useRefreshRead } from "./useRefreshRead";
import type { RunFunction } from "./views";

const sorts = ["displayName", "sizeBytes", "sessionUploadedBytes", "sessionUploadRequests", "sessionAcceptedUploads",
  "lifetimeUploadedBytes", "lifetimeUploadRequests", "lifetimeAcceptedUploads", "lastUploadRequestedAt", "lastUploadedAt"];
const priorities = [["auto", "Automatic"], ["verylow", "Very low"], ["low", "Low"], ["normal", "Normal"], ["high", "High"], ["release", "Release"]];

function parseRating(value: string): number | null {
  const normalized = value.trim();
  if (!/^\d+$/.test(normalized)) return null;
  const parsed = Number(normalized);
  return parsed <= 5 ? parsed : null;
}

type LibraryPageRead = {
  client: RestClient;
  path: string;
  page: CursorPage<LibraryFile> | null;
  updatedAt: Date | null;
  loading: boolean;
  error: string;
};

function LibraryRowActions(props: {
  client: RestClient;
  file: LibraryFile;
  trigger: HTMLButtonElement;
  onDismiss: () => void;
  onDetails: () => void;
}) {
  const { client, file } = props;
  const [link, setLink] = useState("");
  const [message, setMessage] = useState("");
  const [manualCopy, setManualCopy] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    // WHY: WebKit needs the link before the copy tap to preserve transient activation.
    void client.get<LibraryFileDetail>(`library/files/${file.hash}`, controller.signal).then((detail) => {
      if (controller.signal.aborted) return;
      setLink(detail.ed2kLink ?? "");
      if (!detail.ed2kLink) setMessage("No eD2K link is available for this file.");
    }).catch((caught) => {
      if (!controller.signal.aborted) setMessage(errorMessage(caught));
    });
    return () => controller.abort();
  }, [client, file.hash]);
  const copy = async () => {
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(link);
        setMessage("eD2K link copied.");
        return;
      }
    } catch {
      // Keep the link available for manual copying if the browser denies clipboard access.
    }
    setManualCopy(true);
    setMessage("Select the link below to copy it.");
  };
  return <PhoneRowActions name={file.displayName} trigger={props.trigger} onDismiss={props.onDismiss}>
    <button type="button" class="btn" onClick={props.onDetails}><Info size={16} />File details</button>
    <button type="button" class="btn" disabled={!link} onClick={() => void copy()}><Clipboard size={16} />Copy eD2K link</button>
    {message && <p role="status" class="hint">{message}</p>}
    {manualCopy && <input class="form-control" aria-label="eD2K link" readOnly value={link} onFocus={(event) => event.currentTarget.select()} />}
  </PhoneRowActions>;
}

function LibraryMatchingCount({ client, path }: { client: RestClient; path: string }) {
  const [read, setRead] = useState<{
    client: RestClient;
    result: { total: number; updatedAt: Date } | null;
    loading: boolean;
    error: string;
  } | null>(null);
  const request = useRef<AbortController | null>(null);
  const current = read?.client === client ? read : null;
  useLayoutEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, [client]);

  const count = async () => {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    const previous = current?.result ?? null;
    setRead({ client, result: previous, loading: true, error: "" });
    try {
      const { meta } = await client.getPage<LibraryFile>(path, controller.signal);
      if (controller.signal.aborted) return;
      if (meta.total === undefined) throw new Error("The server did not return an exact count.");
      setRead({ client, result: { total: meta.total, updatedAt: new Date() }, loading: false, error: "" });
    } catch (caught) {
      if (!controller.signal.aborted) setRead({ client, result: previous, loading: false, error: errorMessage(caught) });
    } finally {
      if (request.current === controller) request.current = null;
    }
  };

  return <div class="row-actions">
    <button class="btn" type="button" disabled={current?.loading} onClick={() => void count()}>
      {current?.error ? "Retry count" : current?.result ? "Recount matching files" : "Count matching files"}
    </button>
    {current?.loading && <span role="status">Counting matching files…</span>}
    {current?.result && <span role="status">
      {current.result.total.toLocaleString()} matches as of{" "}
      <time dateTime={current.result.updatedAt.toISOString()}>{current.result.updatedAt.toLocaleTimeString()}</time>
    </span>}
    {current?.error && <span role="alert" class="field-error">{current.error}</span>}
  </div>;
}

export function LibraryView(props: {
  client: RestClient;
  run: RunFunction;
  fileHash?: string;
  onSelectFile?: (hash: string | null) => void;
  rootId?: string;
  onSelectRoot?: (id: string) => void;
}) {
  const [pageRead, setPageRead] = useState<LibraryPageRead | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<Array<string | null>>([]);
  const [searchDraft, setSearchDraft] = useState("");
  const [search, setSearch] = useState("");
  const [filtersOpen, setFiltersOpen] = useState(false);
  // A withdrawn root can still have known files with no currently available copy.
  const [view, setView] = useState(props.rootId ? "allKnown" : "present");
  const [sort, setSort] = useState("displayName");
  const [order, setOrder] = useState("asc");
  const [tagDraft, setTagDraft] = useState("");
  const [tag, setTag] = useState("");
  const [localRoot, setLocalRoot] = useState("");
  const rootId = props.rootId ?? localRoot;
  const [chosenRoot, setChosenRoot] = useState<{ id: string; label: string } | null>(null);
  const rootLabel = chosenRoot?.id === rootId ? chosenRoot.label : "";
  const [roots, setRoots] = useState<CursorPage<LibraryRoot> | null>(null);
  const [rootCursor, setRootCursor] = useState<string | null>(null);
  const [rootsError, setRootsError] = useState("");
  const [sharing, setSharing] = useState("");
  const [pageSize, setPageSize] = useState(100);
  const [generation, setGeneration] = useState(0);
  const [selectedHash, setSelectedHash] = useState("");
  const [rowActions, setRowActions] = useState<{ hash: string; trigger: HTMLButtonElement } | null>(null);
  const [detail, setDetail] = useState<LibraryFileDetail | null>(null);
  const [detailRefresh, setDetailRefresh] = useState(0);
  const [detailError, setDetailError] = useState("");
  const [priority, setPriority] = useState("normal");
  const [comment, setComment] = useState("");
  const [rating, setRating] = useState("0");
  const editor = useRef({ hash: "", revision: 0, dirty: false });
  const pendingSaves = useRef(new Set<string>());
  const [savingHashes, setSavingHashes] = useState<ReadonlySet<string>>(() => new Set());
  const filters = new URLSearchParams({ view });
  if (search) filters.set("q", search);
  if (tag) filters.set("tag", tag);
  if (rootId) filters.set("rootId", rootId);
  if (sharing) filters.set("sharingEnabled", sharing);
  const pageParams = new URLSearchParams(filters);
  pageParams.set("limit", String(pageSize));
  pageParams.set("sort", sort);
  pageParams.set("order", order);
  if (cursor) pageParams.set("cursor", cursor);
  const countParams = new URLSearchParams(filters);
  countParams.set("limit", "1");
  countParams.set("countTotal", "true");
  const pagePath = `library/files?${pageParams}`;
  const countPath = `library/files?${countParams}`;
  const currentPage = pageRead?.client === props.client && pageRead.path === pagePath ? pageRead : null;
  const page = currentPage?.page;
  const actionFile = page?.data.find((file) => file.hash === rowActions?.hash);
  const loading = currentPage?.loading ?? true;
  const error = currentPage?.error ?? "";
  const batch = useLibrarySharing(props.client, pagePath, page?.data, loading || Boolean(error),
    () => setGeneration((value) => value + 1));
  const selectedFromPage = page?.data.find((file) => file.hash.toLowerCase() === (props.fileHash ?? selectedHash))
    ?? (props.fileHash ? undefined : page?.data[0]);
  const hash = props.fileHash ?? selectedFromPage?.hash ?? "";
  const selected = selectedFromPage ?? (detail?.hash.toLowerCase() === hash ? detail : null);
  const searchError = searchDraft.trim() && [...searchDraft.trim()].length < 3 ? "Enter at least 3 characters to search filenames." : "";
  const ratingError = parseRating(rating) === null ? "Library file rating must be an integer between 0 and 5." : "";
  const tagError = tagDraft && !/^[A-Za-z0-9-]{1,64}$/.test(tagDraft) ? "Tag names use ASCII letters, digits and hyphens." : "";
  const reset = useCallback(() => { setCursor(null); setHistory([]); setSelectedHash(""); }, []);
  useEffect(() => setRowActions(null), [props.fileHash, pagePath]);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const focusDetail = useRef(false);
  useLayoutEffect(() => {
    if (props.fileHash && focusDetail.current) {
      detailHeading.current?.focus();
      focusDetail.current = false;
    }
  }, [props.fileHash]);

  const openFile = (file: LibraryFile) => {
    const normalizedHash = file.hash.toLowerCase();
    if (props.onSelectFile) {
      if (props.fileHash === normalizedHash) detailHeading.current?.focus();
      else {
        focusDetail.current = true;
        props.onSelectFile(normalizedHash);
      }
    } else setSelectedHash(normalizedHash);
  };

  useEffect(() => {
    const controller = new AbortController();
    setRootsError("");
    const params = new URLSearchParams({ limit: "100" });
    if (rootCursor) params.set("cursor", rootCursor);
    void props.client.getPage<LibraryRoot>(`library/roots?${params}`, controller.signal).then((value) => {
      if (!controller.signal.aborted) setRoots(value);
    }).catch((caught) => { if (!controller.signal.aborted) { setRoots(null); setRootsError(errorMessage(caught)); } });
    return () => controller.abort();
  }, [props.client, rootCursor]);

  const readPage = useCallback(async (signal: AbortSignal) => {
    const client = props.client;
    setPageRead((previous) => previous?.client === client && previous.path === pagePath
      ? { ...previous, loading: true, error: "" }
      : { client, path: pagePath, page: null, updatedAt: null, loading: true, error: "" });
    try {
      const value = await client.getPage<LibraryFile>(pagePath, signal);
      if (signal.aborted) return;
      setPageRead({ client, path: pagePath, page: value, updatedAt: new Date(), loading: false, error: "" });
      setSelectedHash((previous) => value.data.some((file) => file.hash.toLowerCase() === previous) ? previous : "");
    } catch (caught) {
      if (signal.aborted) return;
      if (caught instanceof RestError && caught.code === CURSOR_EXPIRED && cursor) {
        setPageRead(null);
        reset();
        return;
      }
      setPageRead((previous) => previous?.client === client && previous.path === pagePath
        ? { ...previous, loading: false, error: errorMessage(caught) }
        : previous);
    }
  }, [props.client, pagePath, cursor, reset]);
  useRefreshRead(readPage, generation);

  useLayoutEffect(() => {
    editor.current = { hash, revision: 0, dirty: false };
    setDetail(null);
    setDetailError("");
  }, [props.client, hash]);

  const readDetail = useCallback(async (signal: AbortSignal) => {
    setDetailError("");
    const draft = editor.current;
    const revision = draft.revision;
    try {
      const value = await props.client.get<LibraryFileDetail>(`library/files/${hash}`, signal);
      if (signal.aborted || editor.current !== draft) return;
      setDetail(value);
      if (!draft.dirty && draft.revision === revision) {
        setPriority(value.uploadPriority);
        setComment(value.comment);
        setRating(String(value.rating));
      }
    } catch (caught) {
      if (!signal.aborted) { setDetail(null); setDetailError(errorMessage(caught)); }
    }
  }, [props.client, hash]);
  useRefreshRead(hash ? readDetail : null, generation + detailRefresh);

  const markEdited = () => {
    editor.current.revision += 1;
    editor.current.dirty = true;
  };
  const save = () => {
    const parsed = parseRating(rating);
    if (!selected || detail?.hash.toLowerCase() !== hash.toLowerCase() || parsed === null || pendingSaves.current.has(hash)) return;
    const draft = editor.current;
    const revision = draft.revision;
    const name = selected.displayName;
    const update = { uploadPriority: priority, comment, rating: parsed };
    pendingSaves.current.add(hash);
    setSavingHashes(new Set(pendingSaves.current));
    void props.run(async () => {
      try {
        await props.client.patch(`library/files/${hash}`, update);
        // WHY: a delayed acknowledgement belongs to the submitted editor and draft only.
        if (editor.current === draft && draft.revision === revision) {
          draft.revision += 1;
          draft.dirty = false;
          setGeneration((value) => value + 1);
        }
      } catch (caught) {
        throw new Error(`Could not save metadata for ${name}. ${errorMessage(caught)}`, { cause: caught });
      } finally {
        pendingSaves.current.delete(hash);
        setSavingHashes(new Set(pendingSaves.current));
      }
    }, `Library file metadata saved for ${name}`, { refresh: false });
  };

  return <section class={`view-stack library-view${props.fileHash ? " library-selected" : ""}`}>
    <section class="panel card library-list-panel">
      <div class="section-title"><h2>Library</h2><span>{page ? `${page.data.length} on this page · ` : ""}Page {history.length + 1}</span></div>
      {rootId && <p class="hint library-root-scope">Root {rootId} · {roots?.data.find((root) => root.id === rootId)?.path || rootLabel || "Filtered library"}</p>}
      <form class="library-files-toolbar" onSubmit={(event) => { event.preventDefault(); if (searchError || tagError) return; setSearch(searchDraft.trim()); setTag(tagDraft); reset(); }}>
        <div class="library-files-search">
          <label class="library-search-caption" htmlFor="library-filename">Search filename</label>
          <div class="copy-row">
            <input id="library-filename" class="form-control" value={searchDraft} placeholder="Filename" onInput={(event) => setSearchDraft(event.currentTarget.value)} />
            <button class="btn" type="submit" disabled={Boolean(searchError || tagError)}><Search size={15} />Search</button>
            <button class="btn library-filter-toggle" type="button" aria-expanded={filtersOpen} aria-controls="library-file-filters"
              onClick={() => setFiltersOpen((open) => !open)}><SlidersHorizontal size={15} />Filters</button>
          </div>
          {searchError && <span class="field-error">{searchError}</span>}
        </div>
        <div id="library-file-filters" class={`library-file-filters${filtersOpen ? " is-expanded" : ""}`}>
        <label>View<select class="form-select" value={view} onInput={(event) => { setView(event.currentTarget.value); reset(); }}>
          {[ ["present", "Present"], ["shared", "Shared"], ["unavailable", "Unavailable"], ["allKnown", "All known"] ].map(([value, label]) => <option value={value}>{label}</option>)}</select></label>
        <label>Sort<select class="form-select" value={sort} onInput={(event) => { setSort(event.currentTarget.value); reset(); }}>{sorts.map((value) => <option value={value}>{value.replace(/([A-Z])/g, " $1").replace(/^./, (letter) => letter.toUpperCase())}</option>)}</select></label>
        <label>Order<select class="form-select" value={order} onInput={(event) => { setOrder(event.currentTarget.value); reset(); }}><option value="asc">Ascending</option><option value="desc">Descending</option></select></label>
        <label>Tag<input class="form-control" value={tagDraft} onInput={(event) => setTagDraft(event.currentTarget.value)} />{tagError && <span class="field-error">{tagError}</span>}</label>
        <label>Root<select class="form-select" value={rootId} onInput={(event) => {
          const id = event.currentTarget.value;
          (props.onSelectRoot ?? setLocalRoot)(id);
          setChosenRoot({ id, label: event.currentTarget.selectedOptions[0]?.textContent ?? "" });
          reset();
        }}>
          <option value="">All roots</option>{rootId && !roots?.data.some((root) => root.id === rootId) && <option value={rootId}>{rootLabel || `Root ${rootId}`}</option>}
          {roots?.data.map((root) => <option key={root.id} value={root.id}>{root.path}</option>)}</select>
          {(rootCursor || roots?.meta.nextCursor) && <div class="copy-row"><button class="btn" type="button" disabled={!rootCursor} onClick={() => setRootCursor(null)}>First roots</button>
            <button class="btn" type="button" disabled={!roots?.meta.nextCursor} onClick={() => setRootCursor(roots?.meta.nextCursor ?? null)}>More roots</button></div>}
          {rootsError && <span class="field-error">{rootsError}</span>}</label>
        <label>Sharing<select class="form-select" value={sharing} onInput={(event) => { setSharing(event.currentTarget.value); reset(); }}><option value="">All</option><option value="true">Enabled</option><option value="false">Disabled</option></select></label>
        <label>Page size<select class="form-select" value={String(pageSize)} onInput={(event) => { setPageSize(Number(event.currentTarget.value)); reset(); }}>{[50,100,200].map((value) => <option value={value}>{value}</option>)}</select></label>
        </div>
      </form>
      <div class="row-actions">
        <button class="btn" type="button" disabled={loading} onClick={() => setGeneration((value) => value + 1)}>
          {error ? "Retry page" : "Refresh page"}
        </button>
        <LibraryMatchingCount key={countPath} path={countPath} client={props.client} />
      </div>
      {batch.controls}
      {loading && <p role="status">{page ? "Refreshing library page…" : "Loading library page…"}</p>}
      {error && <p role="alert" class="field-error">{error}{currentPage?.updatedAt && <>
        {" "}Showing the last successful page from{" "}
        <time dateTime={currentPage.updatedAt.toISOString()}>{currentPage.updatedAt.toLocaleTimeString()}</time>.
      </>}</p>}
      <TableScroll label="Library files" pinFirstColumn><table class="table table-vcenter card-table library-files-table" aria-label="Library files"><thead><tr><th scope="col">Name</th><th scope="col">Size</th><th scope="col">Presence</th><th scope="col">Sharing</th><th scope="col">Session uploaded</th><th scope="col">Lifetime uploaded</th><th scope="col">Lifetime requests</th><th scope="col">Accepted uploads</th><th scope="col">Last uploaded</th><th scope="col">eD2K hash</th></tr></thead>
        <tbody>{page?.data.map((file) => <tr key={file.hash} class={hash.toLowerCase() === file.hash.toLowerCase() ? "selected-row" : ""}>
          <td><div class="table-row-identity">{props.onSelectFile ? <a class="table-item-link" href={pathForRoute({ tab: "library", fileHash: file.hash, rootId })} onClick={(event) => {
            if (event.button !== 0 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
            event.preventDefault();
            openFile(file);
          }}><span>{file.displayName}</span></a> : <button type="button" class="table-item-link" onClick={() => openFile(file)}><span>{file.displayName}</span></button>}
          <PhoneRowActionButton name={file.displayName} onOpen={(trigger) => setRowActions({ hash: file.hash, trigger })} />
          </div></td>
          <td>{formatBytes(file.sizeBytes ?? undefined)}</td>
          <td>{file.present ? "Present" : "Unavailable"}</td><td>{batch.checkbox(file)}</td><td>{formatBytes(file.sessionUploadedBytes)}</td><td>{formatBytes(file.lifetimeUploadedBytes)}</td><td>{file.lifetimeUploadRequests}</td>
          <td>{file.lifetimeAcceptedUploads}</td><td>{file.lastUploadedAt == null ? "—" : new Date(file.lastUploadedAt * 1000).toLocaleString()}</td><td><code>{file.hash}</code></td>
        </tr>)}{!page?.data.length && <EmptyRow colSpan={10} text={loading ? "Loading library…" : error && !page ? "Library page unavailable." : "No library files match the current filters."} />}</tbody></table></TableScroll>
      <div class="library-files-pagination"><button class="btn" type="button" disabled={!history.length || loading} onClick={() => { const previous = [...history]; setSelectedHash(""); setCursor(previous.pop() ?? null); setHistory(previous); }}>Previous</button>
        <button class="btn" type="button" disabled={!page?.meta.nextCursor || loading} onClick={() => { setSelectedHash(""); setHistory((value) => [...value,cursor]); setCursor(page?.meta.nextCursor ?? null); }}>Next</button></div>
    </section>
    {actionFile && rowActions && !props.fileHash && <LibraryRowActions client={props.client} file={actionFile} trigger={rowActions.trigger}
      onDismiss={() => setRowActions(null)} onDetails={() => { setRowActions(null); openFile(actionFile); }} />}
    <section class="panel card library-detail-panel"><div class="section-title"><h2 ref={detailHeading} tabIndex={-1}>Metadata</h2><span>{selected?.displayName ?? "No selection"}</span>
      {props.fileHash && <button type="button" class="btn" onClick={() => props.onSelectFile?.(null)}>Back to library</button>}</div>
      {hash && <button class="btn" type="button" disabled={batch.busy} onClick={() => setDetailRefresh((value) => value + 1)}>Refresh file details</button>}
      {detailError && <p class="field-error">{detailError}</p>}
      {props.fileHash && !detail && !detailError && <p role="status">Loading file details…</p>}
      {selected && detail?.hash.toLowerCase() === hash.toLowerCase() && <><button class="btn" type="button" disabled={batch.busy} onClick={() => void props.run(() => batch.changeOne(selected), "Sharing policy saved", { refresh: false })}>{selected.sharingEnabled ? "Disable sharing" : "Enable sharing"}</button>
        <form class="editor-grid" onSubmit={(event) => { event.preventDefault(); save(); }}>
          <label>Upload priority<select class="form-select" value={priority} onInput={(event) => { markEdited(); setPriority(event.currentTarget.value); }}>{priorities.map(([value,label]) => <option value={value}>{label}</option>)}</select></label>
          <label>Rating<input class="form-control" value={rating} inputMode="numeric" aria-invalid={ratingError ? "true" : "false"} onInput={(event) => { markEdited(); setRating(event.currentTarget.value); }} /></label>
          <label class="wide-field">Comment<textarea class="form-control" value={comment} onInput={(event) => { markEdited(); setComment(event.currentTarget.value); }} /></label>
          <label class="wide-field">eD2K link<div class="copy-row"><input class="form-control" value={detail.ed2kLink ?? ""} readOnly /><button class="btn" type="button" disabled={!detail.ed2kLink} onClick={() => void navigator.clipboard?.writeText(detail.ed2kLink ?? "")}><Clipboard size={15} />Copy</button></div></label>
          {ratingError && <p class="field-error">{ratingError}</p>}<button class="btn" type="submit" disabled={Boolean(ratingError) || savingHashes.has(hash)}><Save size={15} />Save</button>
        </form>
        <h3>Publication</h3>
        {!selected.sharingEnabled || !detail.sharingEnabled ? <p>Sharing is disabled for this file.</p>
          : !selected.present || !detail.present ? <p>No available copy to publish.</p>
          : <>
            <dl class="detail-grid">{[
              { label: "eD2K", lane: detail.publication.ed2k, extra: "", offer: true },
              { label: "Kad keywords", lane: detail.publication.kadKeyword, extra: ` ${detail.publication.kadKeyword.publishedKeywords}/${detail.publication.kadKeyword.totalKeywords} keywords` },
              { label: "Kad source", lane: detail.publication.kadSource, extra: "" }
            ].map(({ label, lane, extra, offer }) => <div key={label}><dt>{label}</dt><dd>
              <StatusPill value={offer && lane.state === "published" ? "Offered" : lane.state.charAt(0).toUpperCase() + lane.state.slice(1)} />
              {extra}
              {lane.lastSuccessAt != null && <div><small>{offer ? "Last offer" : "Last successful publish"} · {new Date(lane.lastSuccessAt * 1000).toLocaleString()}</small></div>}
            </dd></div>)}</dl>
            <p class="muted">eD2K servers do not acknowledge individual files. A successful Kad publish does not prove another peer can find or download this file.</p>
          </>}
      </>}
      {selected && <FileTags key={hash} client={props.client} hash={hash} />}
    </section>
    {selected && <div class="library-detail-panel"><LibraryLocations key={hash} client={props.client} hash={hash} refreshGeneration={generation} /></div>}
  </section>;
}
