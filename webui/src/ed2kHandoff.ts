export type Ed2kHandoff = { link: string; error?: string };

const MAX_ED2K_LINK_CHARACTERS = 2048;
// A scalar can use four UTF-8 bytes, each represented by three URL characters.
const MAX_ED2K_HANDOFF_LENGTH = "#ed2k=".length + MAX_ED2K_LINK_CHARACTERS * 4 * 3;

/** Read a browser handoff as form input only; the daemon validates on submission. */
export function readEd2kHandoff(fragment: string): Ed2kHandoff | null {
  if (!fragment) return null;
  const invalid = { link: "", error: "Unsupported or malformed eD2K file link" };
  if (fragment.length > MAX_ED2K_HANDOFF_LENGTH) return invalid;
  const fields = new URLSearchParams(fragment.slice(1));
  if (!fields.has("ed2k")) return null;
  const link = fields.get("ed2k") ?? "";
  if (fields.size !== 1 || !isEd2kFileLink(link)) {
    return invalid;
  }
  return { link };
}

export function isEd2kFileLink(value: string): boolean {
  return [...value].length <= MAX_ED2K_LINK_CHARACTERS
    && /^[eE][dD]2[kK]:\/\/\|file\|[^\s\u0000-\u001f\u007f-\u009f]+\|\/$/.test(value);
}

export function clearEd2kHandoff(): void {
  window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
}
