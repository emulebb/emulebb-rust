import { useLayoutEffect, useRef, useState } from "preact/hooks";
import type { HashBatchItem, LibraryFile, RestClient } from "./api";
import { errorMessage } from "./format";
import { OperationCancelledError } from "./views";

const MAX_SELECTION = 100;
type Target = Pick<LibraryFile, "hash" | "displayName">;
type Outcome = Target & { message: string; retry: boolean; warning: boolean };
type Receipt = { enabled: boolean; rows: Outcome[] };

function outcome(target: Target, item: HashBatchItem): Outcome {
  const result = (message: string, retry = false) => ({ ...target, message, retry, warning: item.status === "failed" });
  if (item.status === "accepted") return result("Saved");
  if (item.status === "unchanged") return result("Unchanged");
  const error = item.error;
  // A 207 response can contain committed or uncertain items alongside refusals.
  switch (error?.code) {
    case "NOT_FOUND":
    case "PERSISTENCE_CLOSING":
    case "PERSISTENCE_TOO_LARGE":
    case "PERSISTENCE_FAILED":
      return result(`Failed. ${error.message}`, true);
    case "PERSISTENCE_COMMITTED":
      return result(`Saved. ${error.message} Check the current state.`);
    default:
      return result(`${error?.message ?? "Outcome unknown."} Check the current state before trying again.`);
  }
}

export function useLibrarySharing(
  client: RestClient, pagePath: string, files: LibraryFile[] | undefined, stale: boolean, refresh: () => void
) {
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  const [busy, setBusy] = useState(false);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    setChecked(new Set());
  }, [client, pagePath]);
  useLayoutEffect(() => {
    if (files) setChecked((previous) => previous.size
      ? new Set(files.filter((row) => previous.has(row.hash)).map((row) => row.hash))
      : previous);
  }, [files]);
  // Keep the last result when the refresh expires a cursor and returns to page one.
  useLayoutEffect(() => {
    setReceipt(null);
    setBusy(false);
    return () => {
      active.current?.abort();
      active.current = null;
    };
  }, [client]);

  const page = files ?? [];
  const selected = page.filter((file) => checked.has(file.hash));
  const blocked = busy || stale;
  const failed = receipt?.rows.filter((row) => row.retry && page.some((file) =>
    file.hash === row.hash && file.sharingEnabled !== receipt.enabled)) ?? [];

  const write = async (targets: Target[], enabled: boolean) => {
    if (active.current || !targets.length || targets.length > MAX_SELECTION) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    const hashes = targets.map((file) => file.hash);
    let rows: Outcome[];
    try {
      const items = await client.post<HashBatchItem[]>("library/files/sharing", { hashes, enabled }, controller.signal);
      if (!Array.isArray(items) || items.length !== hashes.length ||
          items.some((item, index) => item?.hash !== hashes[index] ||
            !["accepted", "unchanged", "failed"].includes(item.status))) {
        throw new Error("Incomplete sharing response.");
      }
      rows = targets.map((target, index) => outcome(target, items[index]));
    } catch (caught) {
      rows = targets.map((target) => ({
        ...target, retry: false, warning: true, message: `${errorMessage(caught)} Check sharing before trying again.`
      }));
    }
    if (controller.signal.aborted) return;
    active.current = null;
    setBusy(false);
    refresh();
    return rows;
  };

  const changeOne = async (file: LibraryFile) => {
    const rows = await write([file], !file.sharingEnabled);
    if (!rows) throw new OperationCancelledError();
    if (rows[0].warning) throw new Error(rows[0].message);
  };

  const submit = async (targets: Target[], enabled: boolean, previous?: Receipt) => {
    if (stale) return;
    const rows = await write(targets, enabled);
    if (!rows) return;
    setChecked(new Set());
    const updates = new Map(rows.map((row) => [row.hash, row]));
    setReceipt({ enabled, rows: previous?.rows.map((row) => updates.get(row.hash) ?? row) ?? rows });
  };

  const checkbox = (file: LibraryFile) => <label class="library-share-choice">
    <input type="checkbox" aria-label={`Select ${file.displayName} for sharing`} checked={checked.has(file.hash)}
      disabled={blocked || (selected.length >= MAX_SELECTION && !checked.has(file.hash))}
      onChange={(event) => {
        const next = new Set(selected.map((row) => row.hash));
        if (!event.currentTarget.checked) next.delete(file.hash);
        else if (next.size < MAX_SELECTION) next.add(file.hash);
        setChecked(next);
      }} />
    {file.sharingEnabled ? "Enabled" : "Disabled"}
  </label>;
  const controls = <>
    <div class="row-actions library-sharing-actions" role="group" aria-label="File sharing">
      <span role="status">{busy ? "Saving sharing changes…" : `${selected.length} of ${MAX_SELECTION} selected`}</span>
      <button class="btn" type="button" disabled={blocked || !page.length}
        onClick={() => setChecked(new Set(page.slice(0, MAX_SELECTION).map((row) => row.hash)))}>
        {page.length > MAX_SELECTION ? "Select first 100" : "Select page"}
      </button>
      <button class="btn" type="button" disabled={busy || !selected.length} onClick={() => setChecked(new Set())}>Clear selection</button>
      {[true, false].map((enabled) => <button class="btn" type="button" disabled={blocked || !selected.length}
        onClick={() => void submit(selected, enabled)}>{enabled ? "Enable sharing for selected" : "Disable sharing for selected"}</button>)}
    </div>
    {receipt && <div class="library-share-receipt">
      <p role="status">Last sharing update · {receipt.enabled ? "Enable" : "Disable"} · {receipt.rows.filter((row) => row.warning).length} of {receipt.rows.length} need review</p>
      <details open={receipt.rows.some((row) => row.warning)}>
        <summary>Sharing results</summary>
        <ul>{receipt.rows.map((row) =>
          <li key={row.hash}>{row.displayName} · <code>{row.hash}</code> · {row.message}</li>)}</ul>
      </details>
      {failed.length > 0 && <button class="btn" type="button" disabled={blocked}
        onClick={() => void submit(failed, receipt.enabled, receipt)}>Retry failed ({failed.length})</button>}
    </div>}
  </>;
  return { controls, checkbox, busy, changeOne };
}
