import { expect, test } from "@playwright/test";
import type { DownloadDetail, DownloadSummary, LibraryFile, SearchItem, SearchResult } from "../../src/api";
import { installMockApi, mockDownloadFixture, mockLibraryFileFixture, mockSnapshotFixture } from "../fixtures/mockApi";
import { emptySearchLocalEvidence } from "../fixtures/searchLocalEvidence";

const snapshotTime = 1_782_020_000;
const MiB = 1024 * 1024;
const categories = ["Maps", "Research", "Guides"].map(name => ({ name, tempDir: null, destinationDir: null, comment: "" }));

/** Synthetic public data examples shared by the README and Getting Started walkthrough. */
function transfer(id: number, name: string, category: string, sizeMiB: number, progress: number, rateKiB: number,
  completeSources: number, partialSources: number): DownloadSummary {
  return {
    ...mockDownloadFixture()[0], id: String(id), hash: id.toString(16).repeat(32), name, category,
    sizeBytes: sizeMiB * MiB, progress, downloadRateBytesPerSecond: rateKiB * 1024,
    observedSourceCounts: { completeSources, partialSources },
    createdAt: snapshotTime - id * 900, updatedAt: snapshotTime,
    ...(rateKiB ? { state: "downloading", waitingReason: null } as const
      : { state: "stopped", waitingReason: null, intent: "stopped" } as const)
  };
}

const jobs = [
  transfer(1, "Coastal Atlas.zip", "Maps", 384, 0.724, 624, 12, 8),
  transfer(2, "River Survey.csv", "Research", 96, 0.463, 168, 5, 3),
  transfer(3, "Trail Maps.zip", "Maps", 248, 0.892, 416, 18, 14),
  transfer(4, "Field Guide.pdf", "Guides", 54, 0.317, 0, 0, 0),
  transfer(5, "Wind Data.zip", "Research", 512, 0.188, 312, 8, 6),
  transfer(6, "Terrain Tiles.zip", "Maps", 1280, 0.556, 704, 21, 7)
];

const library: LibraryFile[] = ([
  ["Bird Census.csv", 24], ["Field Notes.pdf", 16], ["Forest Map.png", 42],
  ["Lake Depths.zip", 156], ["Rainfall.csv", 38], ["Soil Survey.pdf", 63]
] as const).map(([displayName, size], index) => ({
  ...mockLibraryFileFixture(), displayName, sizeBytes: size * MiB,
  hash: (index + 10).toString(16).repeat(32)
}));

const results: SearchResult[] = ([
  ["Coastal Atlas.zip", 384, "Arc", 12, 8],
  ["Coastal Habitats.pdf", 28, "Doc", 9, 4],
  ["Coastal Elevation.png", 16, "Image", 7, 3],
  ["Coastal Stations.csv", 74, "Doc", 6, 2],
  ["Coastal Trails.zip", 128, "Arc", 4, 1]
] as const).map(([displayName, size, fileType, completeSources, partialSources], index) => ({
  id: String(index + 1), displayName, fileType, sizeBytes: String(size * MiB),
  hash: index ? String(index + 1).padStart(32, "0") : jobs[0].hash,
  reportedSourceCounts: { completeSources, partialSources }, rating: null,
  local: { ...emptySearchLocalEvidence, downloadId: index ? null : jobs[0].id }
}));
const search: SearchItem = {
  id: "1", query: "Coastal", status: "completed", resultCount: results.length,
  requestedMethod: "automatic", resolvedMethod: "kad"
};

test.use({ locale: "en-US", timezoneId: "UTC" });

test("documentation shows one example queue on desktop and phone", async ({ page }, testInfo) => {
  const mock = installMockApi([]);
  const snapshot = mockSnapshotFixture();
  snapshot.downloads.unfinished = jobs.length;
  snapshot.status.stats.downloadSpeedKiBps = jobs.reduce((sum, job) => sum + job.downloadRateBytesPerSecond, 0) / 1024;
  snapshot.status.stats.uploadSpeedKiBps = 128;
  snapshot.status.runtimeDiagnostics.sharedFileCount = library.length;
  const detail: DownloadDetail = {
    ...jobs[0], nameEditable: true, payloadVerified: false, waitingDetail: null, deliveryRetry: null, failure: null,
    delivery: { path: null, displayPath: null, state: "pending", ownership: "none" }
  };
  await page.clock.setFixedTime(new Date(snapshotTime * 1000));
  await page.addInitScript(() => sessionStorage.setItem("emulebb.webui.apiKey", "sample-key"));
  await page.route("**/api/v1/**", route => {
    const url = new URL(route.request().url());
    const list = (data: unknown[]) => route.fulfill({ json: {
      data, meta: { apiVersion: "v1", nextCursor: null, hasMore: false, total: data.length }
    } });
    switch (url.pathname) {
      case "/api/v1/snapshot": return route.fulfill({ json: { data: snapshot } });
      case "/api/v1/categories": return list(categories);
      case "/api/v1/downloads": return list(url.searchParams.get("view") === "completed" ? [] : jobs);
      case "/api/v1/downloads/1": return route.fulfill({ json: { data: detail } });
      case "/api/v1/searches": return list([search]);
      case "/api/v1/searches/1": return route.fulfill({ json: { data: search } });
      case "/api/v1/searches/1/results": return list(results);
      case "/api/v1/library/files": return list(library);
      default: return mock(route);
    }
  });

  const capture = async (name: string) => {
    await expect(page.locator("html")).toHaveAttribute("data-bs-theme", "dark");
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
    await page.mouse.move(0, 0);
    await page.screenshot({ path: testInfo.outputPath(name), animations: "disabled" });
  };
  const downloads = page.getByRole("table", { name: "Downloads", exact: true });
  await page.setViewportSize({ width: 1440, height: 840 });
  await page.goto("/downloads");
  await expect(downloads.getByRole("progressbar")).toHaveCount(jobs.length);
  await expect(downloads.getByLabel(`Category for ${jobs[0].name}`)).toHaveValue("Maps");
  await capture("desktop-downloads.png");

  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.getByRole("link", { name: "Search", exact: true }).click();
  const table = page.getByRole("table", { name: "Search results" });
  await expect(table.getByText("In downloads", { exact: true })).toBeVisible();
  await expect(table.getByText(results[1].displayName)).toBeVisible();
  await expect(table.getByRole("row").last()).toBeInViewport({ ratio: 1 });
  const filters = page.getByRole("group", { name: "Advanced search filters" }).getByRole("spinbutton");
  const checkFilterWidths = async () => {
    const clearances = await filters.evaluateAll(inputs => {
      const context = document.createElement("canvas").getContext("2d")!;
      return inputs.map(input => {
        const style = getComputedStyle(input);
        context.font = style.fontSize + " " + style.fontFamily;
        const available = input.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        const hint = input.getAttribute("placeholder")!;
        return { hint, space: available - context.measureText(hint).width };
      });
    });
    expect(clearances.map(field => field.hint)).toContain("Minimum complete sources");
    for (const { hint, space } of clearances) expect(space, hint).toBeGreaterThanOrEqual(16);
  };
  await checkFilterWidths();
  const paused = page.getByRole("checkbox", { name: "Queue paused" });
  expect(await paused.evaluate(box => box.clientWidth === box.clientHeight)).toBe(true);
  await capture("webui-desktop-search.png");

  // Exercise a wider fallback even on hosts with compact system fonts.
  const fallback = await page.addStyleTag({ content: '.search-filters input[type="number"] { font-family: monospace; font-size: 1.125rem }' });
  await checkFilterWidths();
  await fallback.evaluate(style => { style.parentNode?.removeChild(style); });

  await page.setViewportSize({ width: 390, height: 800 });
  const nav = page.getByRole("navigation", { name: "Phone views" });
  await nav.getByRole("link", { name: "Downloads" }).click();
  const actions = downloads.getByRole("button", { name: `Actions for ${jobs[0].name}`, exact: true });
  await expect(actions).toBeVisible();
  const checkPhoneSummary = async () => {
    await expect(downloads.getByRole("columnheader", { name: "Progress" })).toBeInViewport({ ratio: 1 });
    await expect(downloads.getByText("72.4%", { exact: true })).toBeInViewport({ ratio: 1 });
    await expect(actions).toBeInViewport({ ratio: 1 });
  };
  await checkPhoneSummary();
  await capture("phone-downloads.png");

  // Laptop and CI images resolve system-ui to fonts with different glyph widths.
  const wideLabels = await page.addStyleTag({
    content: ".transfers-table .status-pill, .transfers-table th { letter-spacing: 0.065em }"
  });
  await checkPhoneSummary();
  await wideLabels.evaluate(style => { style.parentNode?.removeChild(style); });

  await actions.click();
  const sheet = page.getByRole("dialog", { name: jobs[0].name, exact: true });
  await expect(sheet.getByRole("button", { name: "Stop download" })).toBeVisible();
  await capture("webui-phone-download-actions.png");

  await sheet.getByRole("button", { name: "Download details" }).click();
  await expect(page).toHaveURL("/downloads/1");
  await expect(page.getByRole("progressbar", { name: "Download progress" })).toBeVisible();
  const edit = await page.getByRole("button", { name: "Edit download name" }).boundingBox();
  const stop = await page.getByRole("button", { name: "Stop download" }).boundingBox();
  expect(stop!.y - (edit!.y + edit!.height)).toBeGreaterThanOrEqual(8);
  await capture("webui-phone-download-detail.png");

  await nav.getByRole("link", { name: "Library" }).click();
  await expect(page.getByRole("table", { name: "Library files" }).getByText(library[0].displayName)).toBeVisible();
  const sharing = page.getByRole("group", { name: "File sharing" });
  const toolbar = await page.getByRole("button", { name: "Refresh page", exact: true }).boundingBox();
  const controls = await sharing.boundingBox();
  expect(controls!.y - (toolbar!.y + toolbar!.height)).toBeGreaterThanOrEqual(8);
  await expect(sharing.getByRole("button", { name: "Disable sharing for selected" })).toBeInViewport({ ratio: 1 });
  await capture("webui-phone-library.png");
});
