import { useRef, useState } from "preact/hooks";
import { RestError, type DownloadDetail, type RestClient } from "./api";
import { errorMessage } from "./format";
import type { RunFunction } from "./views";

type Edit = { original: string; name: string };

export function DownloadNameEditor({ job, client, run, reload }: {
  job: DownloadDetail;
  client: RestClient;
  run: RunFunction;
  reload: () => void;
}) {
  const [edit, setEdit] = useState<Edit | null>(null);
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  const inFlight = useRef(false);
  const editable = job.nameEditable === true && job.delivery.state === "pending" && job.state !== "completed";
  const changed = edit !== null && job.name !== edit.original;
  const canSave = editable && !changed && !saving && edit !== null && edit.name !== edit.original;

  const save = async () => {
    if (!canSave || !edit || inFlight.current) return;
    inFlight.current = true;
    setSaving(true);
    setMessage("");
    try {
      await run(async () => {
        try {
          await client.patch(`downloads/${job.id}`, { name: edit.name, expectedName: edit.original });
          setEdit(null);
        } catch (error) {
          const conflict = error instanceof RestError && (error.status === 409 || error.status === 404);
          setMessage(conflict
            ? "This download changed or is no longer available. Check the current details before trying again."
            : errorMessage(error));
          throw error;
        } finally {
          reload();
        }
      }, "Download name updated");
    } finally {
      inFlight.current = false;
      setSaving(false);
    }
  };

  if (!edit && !editable) return null;
  return (
    <div class="download-name-editor">
      {!edit ? (
        <button class="btn" type="button" disabled={saving} onClick={() => {
          setMessage("");
          setEdit({ original: job.name, name: job.name });
        }}>Edit download name</button>
      ) : (
        <form onSubmit={(event) => { event.preventDefault(); void save(); }}>
          <div class="form-row">
            <label for="download-name-input">Download name</label>
            <input id="download-name-input" class="form-control" disabled={!editable || saving}
              value={edit.name} onInput={(event) => {
                setEdit({ ...edit, name: event.currentTarget.value });
                setMessage("");
              }} />
            <button class="btn btn-primary" type="submit" disabled={!canSave}>Save name</button>
            <button class="btn" type="button" disabled={saving} onClick={() => setEdit(null)}>Cancel</button>
          </div>
          {message && <p class="field-error" role="alert">{message}</p>}
          {!editable && <p role="status">This job can no longer be renamed. Your edit was not applied.</p>}
          {editable && changed && (
            <div class="form-row">
              <p role="status">The current name changed to <bdi>{job.name}</bdi>. Review it before saving your edit.</p>
              <button class="btn" type="button" disabled={saving} onClick={() => {
                setMessage("");
                setEdit({ ...edit, original: job.name });
              }}>Keep my edit for this name</button>
            </div>
          )}
        </form>
      )}
      {job.sanitizedName && !job.delivery.displayPath && (
        <p class="hint">Planned file name <bdi>{job.sanitizedName}</bdi>. Delivery can shorten it or add a suffix to avoid a collision.</p>
      )}
    </div>
  );
}
