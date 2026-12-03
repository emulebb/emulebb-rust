import type { SearchObservation } from "./api";

type NameGroup = { tokens: Set<string>; names: Set<string>; reporters: Set<string> };

/** Derive an advisory only from the first bounded observation page. */
export function corroboratedNameDisagreement(rows: readonly SearchObservation[]): [string, string] | null {
  let groups: NameGroup[] = [];
  for (const row of rows.slice(0, 50)) {
    const name = row.normalizedName;
    if (!name || name.length > 512 || !row.reporterEndpoint || /\b(?:aka|alias|translated|translation)\b/iu.test(name)) continue;
    const title = name.normalize("NFKD").replace(/\p{M}+/gu, "")
      .replace(/\.[\p{L}\p{N}]{1,5}$/u, "").replace(/\[[^\]]*\]|\([^)]*\)/g, "");
    const letters = title.match(/\p{L}/gu) ?? [];
    if (letters.some((letter) => !/\p{Script=Latin}/u.test(letter))) continue;
    const tokens = new Set((title.toLowerCase().match(/[a-z0-9]+/g) ?? [])
      .filter((token) => token.length >= 3 && !/^(?:\d+[pk]?|x26[45]|h26[45]|hdr|web|bluray|hevc)$/u.test(token)));
    if (tokens.size < 2) continue;
    let reporter: string;
    try {
      reporter = new URL(`http://${row.reporterEndpoint}`).hostname;
    } catch {
      continue;
    }
    const displayName = row.rawName && row.rawName.length <= 512 ? row.rawName : name;
    const merged: NameGroup = { tokens: new Set(tokens), names: new Set([displayName]), reporters: new Set([reporter]) };
    groups = groups.filter((group) => {
      if (![...group.tokens].some((token) => tokens.has(token))) return true;
      for (const token of group.tokens) merged.tokens.add(token);
      for (const candidate of group.names) merged.names.add(candidate);
      for (const address of group.reporters) merged.reporters.add(address);
      return false;
    });
    groups.push(merged);
  }
  const counts = new Map<string, number>();
  for (const group of groups) {
    for (const reporter of group.reporters) counts.set(reporter, (counts.get(reporter) ?? 0) + 1);
  }
  const representatives = groups
    .filter((group) => [...group.reporters].filter((address) => counts.get(address) === 1).length >= 2)
    .map((group) => [...group.names].sort()[0])
    .sort();
  return representatives.length >= 2 ? [representatives[0], representatives[1]] : null;
}
