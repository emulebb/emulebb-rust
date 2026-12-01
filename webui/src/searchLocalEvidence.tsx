import { useEffect, useState } from "preact/hooks";
import type { DownloadDetail, RestClient, SearchLocalEvidence } from "./api";

export function SearchLocalLabels({ local }: { local: SearchLocalEvidence }) {
  const labels: string[] = [];
  if (local.downloadId !== null) labels.push("In downloads");
  if (local.onDisk) labels.push("On disk");
  if (local.shared) labels.push("Shared");
  if (local.lastCompletedAt !== null) labels.push("Previously completed");
  if (labels.length === 0 && local.lastCancellation !== null) labels.push("Previously cancelled");
  if (labels.length === 0) return null;
  return <div class="d-flex flex-wrap gap-1">
    {labels.map((label) => <span class="badge bg-secondary-lt" key={label}>{label}</span>)}
  </div>;
}

export function SearchLocalDetails({ client, local }: { client: RestClient; local: SearchLocalEvidence }) {
  const [download, setDownload] = useState<{ id: string; state: string } | null>(null);
  const downloadId = local.downloadId;
  useEffect(() => {
    if (downloadId === null) return;
    const controller = new AbortController();
    void client.get<DownloadDetail>(`downloads/${downloadId}`, controller.signal)
      .then(({ state }) => {
        if (!controller.signal.aborted) setDownload({ id: downloadId, state: state.replaceAll("-", " ") });
      })
      .catch(() => {
        if (!controller.signal.aborted) setDownload({ id: downloadId, state: "Unavailable" });
      });
    return () => controller.abort();
  }, [client, downloadId]);
  return <dl>
    <dt>In library</dt><dd>{local.inLibrary ? "Yes" : "No"}</dd>
    {downloadId !== null && <><dt>Download state</dt>
      <dd>{download?.id === downloadId ? download.state : "Loading…"}</dd></>}
    {local.lastCompletedAt !== null && <><dt>Last completed</dt>
      <dd>{new Date(local.lastCompletedAt * 1000).toLocaleString()}</dd></>}
    {local.lastCancellation && <><dt>Last cancelled</dt>
      <dd>{new Date(local.lastCancellation.cancelledAt * 1000).toLocaleString()}</dd></>}
  </dl>;
}
