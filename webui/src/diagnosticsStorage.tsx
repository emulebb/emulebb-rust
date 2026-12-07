import { useCallback, useEffect, useId, useRef, useState } from "preact/hooks";
import { RefreshCw } from "lucide-preact";
import type { RestClient, StorageRole, StorageStatus } from "./api";
import { EmptyRow, TableScroll } from "./components";
import { errorMessage, formatBytes } from "./format";
import { useRefreshRead } from "./useRefreshRead";

const roleLabels: Record<StorageRole["kind"], string> = {
  profile: "Profile",
  temp: "Temporary downloads",
  incoming: "Incoming downloads",
  shared: "Shared files",
  categoryTemp: "Category temp",
  categoryIncoming: "Category incoming",
  webUi: "WebUI",
  diagnostics: "Diagnostics"
};

export function DiagnosticsStorage({ client, focused }: { client: RestClient; focused?: boolean }) {
  const heading = useId();
  const section = useRef<HTMLElement>(null);
  useEffect(() => {
    if (focused) section.current?.focus();
  }, [focused]);
  const [storage, setStorage] = useState<StorageStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [generation, setGeneration] = useState(0);
  const read = useCallback(async (signal: AbortSignal) => {
    setLoading(true);
    setError("");
    try {
      const value = await client.get<StorageStatus>("storage", signal);
      if (!signal.aborted) setStorage(value);
    } catch (caught) {
      if (!signal.aborted) setError(errorMessage(caught));
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [client]);
  useRefreshRead(read, generation);

  return (
    <section class="panel card" aria-labelledby={heading} ref={section} tabIndex={-1}>
      <div class="section-title">
        <h2 id={heading}>Storage</h2>
        <button class="btn" type="button" disabled={loading} onClick={() => setGeneration((value) => value + 1)}>
          <RefreshCw size={15} aria-hidden="true" />
          Refresh storage
        </button>
      </div>
      <p class="hint" role="status" hidden={!loading}>{storage ? "Refreshing storage…" : "Loading storage…"}</p>
      {error && <p class="notice alert alert-danger" role="alert">
        Could not load storage. {error}{storage && " Showing the last successful reading."}
      </p>}
      {storage && <TableScroll label="Storage locations">
        <table class="table table-vcenter card-table" aria-label="Storage locations" aria-busy={loading}>
          <thead><tr><th scope="col">Path</th><th scope="col">Roles</th><th scope="col">Available</th><th scope="col">Total</th></tr></thead>
          <tbody>
            {storage.locations.length === 0 && <EmptyRow colSpan={4} text="No storage locations." />}
            {storage.locations.map((location, index) => (
              <tr key={location.path === null ? `display:${index}` : `native:${location.path}`}>
                <td class="path-cell">{location.displayPath}</td>
                <td>{location.roles.map((role) => role.name ? `${roleLabels[role.kind]} · ${role.name}` : roleLabels[role.kind]).join(", ")}</td>
                <td>{location.availableBytes === null ? "Unavailable" : formatBytes(location.availableBytes)}</td>
                <td>{location.totalBytes === null ? "Unavailable" : formatBytes(location.totalBytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>}
    </section>
  );
}
