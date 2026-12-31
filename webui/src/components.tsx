import type { ComponentChildren } from "preact";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { EllipsisVertical, TriangleAlert, X } from "lucide-preact";

export const phoneLayoutQuery = "(max-width: 639px)";

export function PhoneRowActionButton(props: { name: string; onOpen: (button: HTMLButtonElement) => void }) {
  return <button type="button" class="btn phone-row-action-trigger" aria-haspopup="dialog"
    aria-label={`Actions for ${props.name}`} onClick={(event) => props.onOpen(event.currentTarget)}>
    <EllipsisVertical size={18} aria-hidden="true" />
  </button>;
}

/** Keep row actions in the top layer so horizontally scrolled columns cannot clip them. */
export function PhoneRowActions(props: {
  name: string;
  trigger: HTMLButtonElement;
  onDismiss: () => void;
  children: ComponentChildren;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useLayoutEffect(() => {
    const element = dialog.current!;
    element.showModal();
    const query = element.ownerDocument.defaultView?.matchMedia(phoneLayoutQuery);
    const closeOnDesktop = () => {
      if (!query?.matches) element.close();
    };
    query?.addEventListener("change", closeOnDesktop);
    return () => {
      query?.removeEventListener("change", closeOnDesktop);
      element.close();
      if (props.trigger.getClientRects().length) props.trigger.focus({ preventScroll: true });
    };
  }, [props.trigger]);
  return <dialog ref={dialog} class="phone-row-actions" aria-labelledby={heading}
    onClose={(event) => { if (!event.currentTarget.open) props.onDismiss(); }}
    onClick={(event) => { if (event.currentTarget === event.target) props.onDismiss(); }}>
    <div class="phone-row-actions-body">
      <header>
        <h3 id={heading}>{props.name}</h3>
        <button type="button" class="btn btn-icon" aria-label="Close actions" onClick={props.onDismiss}><X size={18} aria-hidden="true" /></button>
      </header>
      {props.children}
    </div>
  </dialog>;
}

/** Keep refresh failures visible without inserting a row above loaded content. */
export function UpdateWarning({ message }: { message?: string }) {
  return <span class="update-warning" role="status" title={message ? `Update delayed: ${message}` : undefined}
    tabIndex={message ? 0 : undefined}>
    {message && <><TriangleAlert size={16} aria-hidden="true" /><span class="visually-hidden">Update delayed: {message}</span></>}
  </span>;
}

/** Navigate one bounded cursor page without accumulating earlier rows. */
export function missingDestination(categories: readonly string[], category: string) {
  return category !== "" && !categories.includes(category);
}

/** Keep a deleted choice visible until the operator explicitly replaces it. */
export function DownloadDestination(props: {
  categories: readonly string[]; value: string; onChange: (category: string) => void;
  label: string; disabled?: boolean;
}) {
  const removed = missingDestination(props.categories, props.value);
  return <>
    <select class="form-select" aria-label={props.label} value={props.value} disabled={props.disabled}
      onInput={(event) => props.onChange(event.currentTarget.value)}>
      <option value="">Download uncategorized</option>
      {removed && <option value={props.value} disabled>{props.value} (unavailable)</option>}
      {props.categories.map((name) => <option key={name} value={name}>Download to {name}</option>)}
    </select>
    {removed && <span role="alert">Choose a new download destination. The selected category is unavailable.</span>}
  </>;
}

export function CursorControls(props: { cursor: string | null; nextCursor: string | null; loading: boolean; change: (cursor: string | null) => void }) {
  return <div class="row-actions">
    <button class="btn" type="button" disabled={props.loading || props.cursor === null} onClick={() => props.change(null)}>First page</button>
    <button class="btn" type="button" disabled={props.loading || !props.nextCursor} onClick={() => props.change(props.nextCursor)}>Next page</button>
  </div>;
}

/** Retain every table column while keeping overflow local and keyboard reachable. */
export function TableScroll(props: { children: ComponentChildren; label?: string; pinFirstColumn?: boolean }) {
  const container = useRef<HTMLDivElement>(null);
  const hintId = useId();
  const [overflow, setOverflow] = useState(false);
  useEffect(() => {
    const element = container.current!;
    // WHY: Cleanup can outlive the global DOM; retain the element's window for listener ownership.
    const ownerWindow = element.ownerDocument.defaultView;
    const measure = () => setOverflow(element.scrollWidth > element.clientWidth + 1);
    measure();
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(measure);
    observer?.observe(element);
    if (element.firstElementChild) observer?.observe(element.firstElementChild);
    ownerWindow?.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      ownerWindow?.removeEventListener("resize", measure);
    };
  }, []);
  return (
    <div class={props.pinFirstColumn ? "table-region pin-first-column" : "table-region"}>
      <div class="table-wrap" ref={container} tabIndex={overflow ? 0 : undefined}
        role={overflow ? "region" : undefined} aria-label={overflow ? props.label ?? "Table columns" : undefined}
        aria-describedby={overflow ? hintId : undefined} onFocusCapture={(event) => {
          const target = event.target as Element;
          // WHY: mobile WebKit can leave a focused row action clipped after keyboard scrolling.
          if (overflow && target !== event.currentTarget) {
            target.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
          }
        }}>
        {props.children}
      </div>
      <p id={hintId} class="table-scroll-hint hint" hidden={!overflow}>Scroll horizontally for more columns</p>
    </div>
  );
}

export function Metric(props: { label: string; value: string }) {
  return (
    <section class="metric card">
      <div class="card-body">
        <span class="text-secondary">{props.label}</span>
        <strong>{props.value}</strong>
      </div>
    </section>
  );
}

export function StatusPill(props: { value: string }) {
  const className = useMemo(() => {
    const value = props.value.toLowerCase();
    if (
      value.includes("connected") ||
      value.includes("downloading") ||
      value.includes("uploading") ||
      value.includes("monitored") ||
      value.includes("open") ||
      value.includes("complete") ||
      value === "ok" ||
      value === "highid" ||
      value.includes("published")
    ) {
      return "status-pill badge bg-success-lt";
    }
    if (value.includes("error") || value.includes("firewall") || value.includes("banned") || value.includes("failed") || value.includes("blocked")) {
      return "status-pill badge bg-danger-lt";
    }
    if (value === "lowid" || value.includes("connecting") || value.includes("paused") || value.includes("insufficient") || value.includes("idle") || value.includes("queued") || value.includes("active")) {
      return "status-pill badge bg-warning-lt";
    }
    return "status-pill badge bg-secondary-lt";
  }, [props.value]);
  return <span class={className}>{props.value}</span>;
}

export function Action(props: { title: string; description?: string; icon: ComponentChildren; onClick: () => void; disabled?: boolean }) {
  return (
    <button type="button" class="btn btn-icon btn-outline-secondary icon-button" aria-label={props.title}
      title={props.description ?? props.title} disabled={props.disabled} onClick={props.onClick}>
      {props.icon}
    </button>
  );
}

export function EmptyRow(props: { colSpan: number; text: string }) {
  return (
    <tr>
      <td colSpan={props.colSpan} class="empty-cell">
        {props.text}
      </td>
    </tr>
  );
}

export function JsonPanel(props: { value: unknown }) {
  return <pre class="json-panel">{JSON.stringify(props.value ?? {}, null, 2)}</pre>;
}
