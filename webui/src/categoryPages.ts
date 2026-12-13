import { type Category, type RestClient } from "./api";

export function readCategoryPage(client: RestClient, cursor: string | null, signal: AbortSignal) {
  const query = new URLSearchParams({ limit: "100" });
  if (cursor) query.set("cursor", cursor);
  return client.getPage<Category>(`categories?${query}`, signal);
}

/** Complete a cancellable pass without keeping paths or comments in selectors. */
export async function readCategoryNames(client: RestClient, signal: AbortSignal): Promise<string[]> {
  const names: string[] = [];
  const cursors = new Set<string>();
  let cursor: string | null = null;
  for (;;) {
    signal.throwIfAborted();
    const { data, meta } = await readCategoryPage(client, cursor, signal);
    signal.throwIfAborted();
    for (const category of data) names.push(category.name);
    if (!meta.hasMore) return names;
    if (!data.length || !meta.nextCursor || cursors.has(meta.nextCursor)) {
      throw new Error("Category pagination did not advance.");
    }
    cursor = meta.nextCursor;
    cursors.add(cursor);
  }
}
