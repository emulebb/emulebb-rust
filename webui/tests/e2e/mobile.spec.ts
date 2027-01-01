import { expect, test, type Page } from "@playwright/test";
import type { DownloadSource, DownloadSummary, SearchItem, SearchResult } from "../../src/api";
import { installMockApi, mockDownloadFixture, type RecordedApiRequest } from "../fixtures/mockApi";
import { emptySearchLocalEvidence } from "../fixtures/searchLocalEvidence";

const meta = { apiVersion: "2.0.0", nextCursor: null, hasMore: false };
const hash = "00112233445566778899aabbccddeeff";

async function expectNoOverflow(page: Page) {
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
}

for (const width of [320, 390]) {
  test(`phone workflow opens Downloads, confirms handoff and controls jobs at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 640 });
    await page.clock.install();
    const link = `ed2k://|file|Sample.bin|42|${hash}|/`;
    const requests: RecordedApiRequest[] = [];
    const mock = installMockApi(requests);
    let job: DownloadSummary = { ...mockDownloadFixture()[0], name: "Sample-" + "long-name-".repeat(24) + ".bin" };
    let detailsReads = 0;
    const controls: string[] = [];
    await page.route("**/api/v1/**", async (route) => {
      const url = new URL(route.request().url());
      const path = url.pathname.slice("/api/v1/".length);
      if (route.request().method() === "GET" && path === "downloads") {
        return route.fulfill({ json: { data: [job], meta: { ...meta, nextCursor: url.searchParams.has("cursor") ? null : "next-jobs", hasMore: !url.searchParams.has("cursor") } } });
      }
      if (path === "downloads/1") {
        detailsReads++;
        if (detailsReads === 2) return route.fulfill({ status: 503, json: { error: { message: "Details temporarily unavailable" } } });
        return route.fulfill({ json: { data: { ...job, payloadVerified: false, delivery: { path: null, displayPath: null, state: "pending", ownership: "none" }, failure: null } } });
      }
      if (path === "downloads/stop" || path === "downloads/start") {
        controls.push(path);
        job = path === "downloads/stop" ? { ...job, intent: "stopped", state: "stopped", waitingReason: null, downloadRateBytesPerSecond: 0 }
          : { ...job, intent: "started", state: "downloading", waitingReason: null, downloadRateBytesPerSecond: 2048 };
        return route.fulfill({ json: { data: [{ id: job.id, status: "accepted" }] } });
      }
      if (path === "downloads/verify") {
        controls.push(path);
        return route.fulfill({ json: { data: [{ id: job.id, status: "accepted" }] } });
      }
      return mock(route);
    });
    await page.goto("/");
    await expect(page).toHaveURL("/");
    const suffix = `?from=phone#ed2k=${encodeURIComponent(link)}`;
    await page.goto(`/downloads${suffix}`);
    await expect(page).toHaveURL(`/downloads${suffix}`);
    await expect(page.getByRole("heading", { name: "Connect to the local daemon" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Phone views" })).toHaveCount(0);
    await page.getByLabel("API key", { exact: true }).fill("sample-key");
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    const input = page.getByRole("textbox", { name: "eD2K links" });
    await expect(input).toHaveValue(link);
    await expect(page.getByRole("combobox", { name: "Link destination" })).toHaveValue("");
    const stopped = page.getByRole("checkbox", { name: "Stopped", exact: true });
    expect(await stopped.evaluate(box => box.clientWidth === box.clientHeight)).toBe(true);
    await expectNoOverflow(page);
    expect(requests.some((request) => request.method === "POST" && request.path === "downloads")).toBe(false);
    await page.getByRole("button", { name: "Add links", exact: true }).click();
    await expect.poll(() => requests.find((request) => request.method === "POST" && request.path === "downloads")?.body).toContain(link);
    await expect(page).toHaveURL("/downloads?from=phone");
    const table = page.getByRole("table", { name: "Downloads" });
    await expect(table).toBeVisible();
    await expectNoOverflow(page);
    await page.screenshot({ path: testInfo.outputPath("phone-downloads.png") });
    await expect(table.getByRole("columnheader", { name: "Speed" })).toBeVisible();
    const trigger = table.getByRole("button", { name: `Actions for ${job.name}`, exact: true });
    const originalX = (await trigger.boundingBox())?.x;
    await page.getByRole("region", { name: "Downloads", exact: true }).evaluate((element) => { element.scrollLeft = element.scrollWidth; });
    await expect.poll(async () => (await trigger.boundingBox())?.x).toBe(originalX);
    const actions = page.getByRole("dialog", { name: job.name, exact: true });
    await trigger.click();
    await expect(actions).toBeVisible();
    expect(await actions.evaluate((element) => element.closest(".table-wrap"))).toBeNull();
    await expectNoOverflow(page);
    await page.screenshot({ path: testInfo.outputPath("phone-download-actions.png") });
    await page.keyboard.press("Escape");
    await expect(actions).toBeHidden();
    await expect(trigger).toBeFocused();
    await trigger.click();
    await actions.getByRole("button", { name: "Stop download", exact: true }).click();
    await expect(actions).toBeHidden();
    await trigger.click();
    await actions.getByRole("button", { name: "Start download", exact: true }).click();
    await trigger.click();
    await actions.getByRole("button", { name: "Verify download", exact: true }).click();
    await expect(page.getByText("The daemon did not report what was verified.")).toBeVisible();
    expect(controls).toEqual(["downloads/stop", "downloads/start", "downloads/verify"]);
    await expect(page).toHaveURL("/downloads?from=phone");
    await trigger.click();
    await actions.getByRole("button", { name: "Download details", exact: true }).click();
    await expect(page).toHaveURL("/downloads/1");
    const details = page.locator("section.panel").filter({ has: page.getByRole("heading", { name: "Download details" }) });
    await expect(details.getByText(job.name, { exact: true })).toBeVisible();
    await page.clock.fastForward(10_000);
    await expect(details.getByRole("status", { name: "Update delayed: Details temporarily unavailable", exact: true })).toBeVisible();
    await expect(details.getByText(job.name, { exact: true })).toBeVisible();
    const sections = details.getByRole("group", { name: "Download detail sections" });
    await expect(sections).toBeVisible();
    await page.setViewportSize({ width: 1280, height: 840 });
    await expect(sections).toHaveCount(0);
    await expect(page).toHaveURL("/downloads/1");
    await expect(details.getByText(job.name, { exact: true })).toBeVisible();
    await page.setViewportSize({ width, height: 640 });
    await expect(sections).toBeVisible();
    await page.reload();
    await expect(page).toHaveURL("/downloads/1");
    await expect(details.getByText(job.name, { exact: true })).toBeVisible();
    const info = sections.getByRole("button", { name: "Info", exact: true });
    await expect(info).toHaveAttribute("aria-pressed", "true");
    await expect(details.getByRole("progressbar", { name: "Download progress" })).toBeVisible();
    await expect(details.getByText("Download speed", { exact: true })).toBeVisible();
    await expect(details.getByText(job.hash, { exact: true })).toBeVisible();
    expect(requests.some((request) => request.path === "downloads/1/sources")).toBe(false);
    const sourcesSection = sections.getByRole("button", { name: "Sources", exact: true });
    await sourcesSection.click();
    await expect(sourcesSection).toHaveAttribute("aria-pressed", "true");
    const sources = details.getByRole("table").filter({ hasText: "Sample Peer" });
    await expect(sources).toBeVisible();
    await expect(sources.getByRole("columnheader", { name: "Connection route" })).toBeVisible();
    await expect(details.getByText(job.hash, { exact: true })).toHaveCount(0);
    await expect(page).toHaveURL("/downloads/1");
    await expectNoOverflow(page);
    await page.screenshot({ path: testInfo.outputPath("phone-download-sources.png") });
    const parts = sections.getByRole("button", { name: "Parts", exact: true });
    await parts.click();
    await expect(parts).toHaveAttribute("aria-pressed", "true");
    await expect.poll(() => requests.some((request) => request.path === "downloads/1/parts")).toBe(true);
    await expect(page).toHaveURL("/downloads/1");
    await info.click();
    await expect(info).toHaveAttribute("aria-pressed", "true");
    await expect(details.getByText(job.hash, { exact: true })).toBeVisible();
    await expect(page).toHaveURL("/downloads/1");
    await page.screenshot({ path: testInfo.outputPath("phone-download-info.png") });
    await details.getByRole("button", { name: "Stop download", exact: true }).click();
    await expect(details.getByRole("button", { name: "Start download", exact: true })).toBeVisible();
    expect(controls).toEqual(["downloads/stop", "downloads/start", "downloads/verify", "downloads/stop"]);
    await expect(page).toHaveURL("/downloads/1");
    await page.goBack();
    await expect(page).toHaveURL("/downloads?from=phone");
    await expect(details).toHaveCount(0);
    await page.getByRole("button", { name: "Next page" }).click();
    await expect(page.getByRole("button", { name: "First page" })).toBeEnabled();
  });

  test(`phone workflow searches and queues results at ${width}px`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 600 });
    await page.addInitScript(() => sessionStorage.setItem("emulebb.webui.apiKey", "sample-key"));
    await page.clock.install();
    const mock = installMockApi([]);
    const entries: SearchItem[] = [{ id: "7", query: "Existing search", status: "completed", resultCount: 12 }];
    const results: SearchResult[] = Array.from({ length: 12 }, (_, index) => ({
      id: String(index + 1), hash: index.toString(16).padStart(32, "0"), displayName: `Sample result ${index + 1}`, sizeBytes: "1024", sources: 6,
      rating: null,
      reportedSourceCounts: { completeSources: 2, partialSources: 4 },
      local: emptySearchLocalEvidence
    }));
    let searchBody: unknown;
    let resultReads = 0;
    let holdResult = () => {};
    let finishQueue: (() => void) | undefined;
    await page.route("**/api/v1/**", async (route) => {
      const url = new URL(route.request().url());
      const path = url.pathname.slice("/api/v1/".length);
      if (path === "searches") {
        if (route.request().method() === "POST") {
          searchBody = route.request().postDataJSON();
          const created: SearchItem = { id: "8", query: "Phone search", status: "running", resultCount: 12 };
          if (!entries.some((entry) => entry.id === created.id)) entries.unshift(created);
          return route.fulfill({ json: { data: created } });
        }
        return route.fulfill({ json: { data: entries, meta } });
      }
      if (/^searches\/[78]$/.test(path)) return route.fulfill({ json: { data: entries.find((item) => item.id === path.at(-1)) } });
      if (/^searches\/[78]\/results$/.test(path)) {
        if (path === "searches/7/results" && ++resultReads === 2) {
          await new Promise<void>((resolve) => { holdResult = resolve; });
          return route.fulfill({ status: 503, json: { error: { message: "Results temporarily unavailable" } } });
        }
        return route.fulfill({ json: { data: url.searchParams.has("cursor") ? results.slice(0, 1) : results,
          meta: { ...meta, nextCursor: url.searchParams.has("cursor") ? null : "next-results" } } });
      }
      if (path === "searches/7/results/8/download") {
        await new Promise<void>((resolve) => { finishQueue = resolve; });
        const job = { ...mockDownloadFixture()[0], hash: results[7].hash };
        results[7].local = { ...emptySearchLocalEvidence, downloadId: job.id };
        return route.fulfill({ status: 201, json: { data: job } });
      }
      return mock(route);
    });
    await page.goto("/searches/7?source=phone");
    await expect(page).toHaveURL("/searches/7?source=phone");
    const nav = page.getByRole("navigation", { name: "Phone views" });
    await expect(nav.getByRole("link", { name: "Search" })).toHaveAttribute("aria-current", "page");
    const table = page.locator("table.search-results-table");
    const row = table.getByRole("row").filter({ hasText: "Sample result 8" });
    await expect(table).toBeVisible();
    await row.scrollIntoViewIfNeeded();
    const scroll = await page.evaluate(() => window.scrollY);
    await page.clock.fastForward(10_000);
    await expect.poll(() => resultReads).toBe(2);
    await expect(row).toBeVisible();
    holdResult();
    await expect(page.locator(".update-warning").filter({ hasText: "Results temporarily unavailable" })).toBeVisible();
    expect(await page.evaluate(() => window.scrollY)).toBe(scroll);
    await row.getByRole("button", { name: "Download", exact: true }).click();
    await expect(row.getByRole("button", { name: "Queuing…" })).toBeDisabled();
    await expect.poll(() => Boolean(finishQueue)).toBe(true);
    finishQueue?.();
    await expect(row.getByText("In downloads", { exact: true })).toBeVisible();
    await page.screenshot({ path: testInfo.outputPath("phone-search.png") });
    await nav.getByRole("link", { name: "Downloads" }).click();
    await expect(page).toHaveURL("/downloads");
    await page.goBack();
    await expect(page).toHaveURL("/searches/7?source=phone");
    await expect(row.getByText("In downloads", { exact: true })).toBeVisible();
    const pagination = page.getByRole("group", { name: "Search result pages" });
    await pagination.getByRole("button", { name: "Next page" }).click();
    await expect(pagination.getByRole("button", { name: "First page" })).toBeEnabled();
    await page.getByRole("combobox", { name: "Search method", exact: true }).selectOption("kad");
    await page.getByRole("combobox", { name: "File type", exact: true }).selectOption("audio");
    await page.getByRole("textbox", { name: "Search query" }).fill("Phone search");
    await page.getByRole("button", { name: "Start", exact: true }).click();
    await expect(page).toHaveURL("/searches/8");
    expect(searchBody).toEqual({ query: "Phone search", method: "kad", type: "audio" });
    await expectNoOverflow(page);
    await page.setViewportSize({ width: 1280, height: 840 });
    await expect(page).toHaveURL("/searches/8");
    await expect(table).toBeVisible();
    await page.setViewportSize({ width, height: 640 });
    await page.reload();
    await expect(page).toHaveURL("/searches/8");
    await expect(table).toBeVisible();
    await nav.getByRole("button", { name: "More", exact: true }).click();
    await expect(page.getByRole("navigation", { name: "More views" }).getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("href", "/settings");
  });
}

for (const [layout, width] of [["desktop", 1280], ["phone workflow", 390]] as const) {
  test(`${layout} keeps Kad discovery when a Buddy callback retires`, async ({ page }) => {
    await page.setViewportSize({ width, height: 720 });
    await page.addInitScript(() => sessionStorage.setItem("emulebb.webui.apiKey", "sample-key"));
    await page.clock.install();
    const mock = installMockApi([]);
    const callback: DownloadSource = {
      id: "17", userHash: "53".repeat(16), userName: "", address: "", port: 0, lowId: true,
      discoverySource: "kad", connectionRoute: "kadBuddyCallback", downloadState: "downloading",
      downloadRateBytesPerSecond: 2048, viewSharedFiles: false, sharedFilesRequestPending: false,
      clientSoftware: "aMule", reportedFileNames: [], reportedFileNamesHasMore: false
    };
    await page.route("**/api/v1/**", (route) => {
      if (new URL(route.request().url()).pathname === "/api/v1/downloads/1/sources") {
        return route.fulfill({ json: { data: [callback], meta } });
      }
      return mock(route);
    });
    await page.goto("/downloads/1");
    const details = page.locator("section.panel").filter({ has: page.getByRole("heading", { name: "Download details" }) });
    if (layout === "desktop") {
      await details.locator("summary").filter({ hasText: /^Sources$/ }).click();
    } else {
      await details.getByRole("button", { name: "Sources", exact: true }).click();
    }
    const source = details.getByRole("row").filter({ has: page.getByRole("cell", { name: "17", exact: true }) });
    const cell = (name: string) => source.getByRole("cell", { name, exact: true });
    await expect(cell("Kad")).toBeVisible();
    await expect(cell("Low ID")).toBeVisible();
    await expect(cell("Kad buddy callback")).toBeVisible();
    await expect(source.getByRole("button", { name: "Shared-file browsing unavailable" })).toBeDisabled();
    await expectNoOverflow(page);

    callback.connectionRoute = "idle";
    callback.downloadState = "remembered";
    callback.downloadRateBytesPerSecond = 0;
    await page.clock.fastForward(10_000);
    await expect(cell("Idle")).toBeVisible();
    await expect(cell("Kad")).toBeVisible();
    await expect(cell("Low ID")).toBeVisible();
    await expect(source.getByRole("button", { name: "Shared-file browsing unavailable" })).toBeDisabled();
    await expectNoOverflow(page);
  });
}

test("phone workflow identifies skipped links after a session expires without retaining the paste", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.addInitScript(() => sessionStorage.setItem("emulebb.webui.apiKey", "sample-key"));
  const mock = installMockApi([]);
  const links = [1, 2, 3, 4].map(n => `ed2k://|file|Private-${n}.bin|42|${String(n).repeat(32)}|/`);
  const writes: string[] = [];
  await page.route("**/api/v1/**", route => {
    const request = route.request();
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/api/v1/downloads") return mock(route);
    writes.push(request.postDataJSON().source.link);
    if (writes.length === 1) return route.fulfill({ status: 201, json: { data: mockDownloadFixture()[0] } });
    return route.fulfill({ status: 401, json: { error: { code: "UNAUTHORIZED", message: links[1] } } });
  });
  await page.goto("/downloads");
  const toggle = page.getByRole("button", { name: "Add eD2K links", exact: true });
  const input = page.getByRole("textbox", { name: "eD2K links" });
  await toggle.click();
  await input.fill(links.join("\n"));
  await page.getByRole("button", { name: "Add links", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connect to the local daemon" })).toBeVisible();
  expect(writes).toEqual(links.slice(0, 2));
  await expect(input).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("Private-");
  const warning = page.getByRole("alert").filter({ hasText: "Session expired" });
  await expect(warning).toContainText("check link 2 of 4 in Downloads");
  await expect(warning).toContainText("Links 3–4 were not attempted");
  await expectNoOverflow(page);
  expect(await page.evaluate(() => sessionStorage.getItem("emulebb.webui.apiKey"))).toBeNull();
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain("Private-");
  await page.getByLabel("API key", { exact: true }).fill("replacement");
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  await toggle.click();
  await expect(input).toHaveValue("");
  await expect(warning).toHaveCount(0);
  expect(writes).toEqual(links.slice(0, 2));
});

test("phone workflow rejects the removed mobile URLs", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 640 });
  await page.route("**/api/v1/**", installMockApi([]));
  for (const path of ["/mobile", "/mobile/searches/7"]) {
    await page.goto(path);
    await expect(page).toHaveURL(path);
    await expect(page.getByRole("heading", { name: "Page not found" })).toBeVisible();
  }
});

test("phone workflow opens a library file from its table and retains its resource URL", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 640 });
  await page.addInitScript(() => {
    sessionStorage.setItem("emulebb.webui.apiKey", "sample-key");
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (value: string) => { sessionStorage.setItem("copiedEd2kLink", value); } }
    });
  });
  await page.route("**/api/v1/**", installMockApi([]));
  await page.goto("/library");
  const filters = page.getByRole("button", { name: "Filters", exact: true });
  const sort = page.getByRole("combobox", { name: "Sort", exact: true });
  await expect(sort).toBeHidden();
  await filters.click();
  await expect(sort).toBeVisible();
  await filters.click();
  await expect(sort).toBeHidden();
  const table = page.getByRole("region", { name: "Library files", exact: true }).getByRole("table");
  const file = table.getByRole("link", { name: "Shared Sample.bin", exact: true });
  const detailPath = "/library/ffeeddccbbaa99887766554433221100";
  await expect(file).toHaveAttribute("href", detailPath);
  await expect(table.getByRole("columnheader", { name: "eD2K hash" })).toBeVisible();
  const trigger = table.getByRole("button", { name: "Actions for Shared Sample.bin", exact: true });
  await trigger.click();
  const actions = page.getByRole("dialog", { name: "Shared Sample.bin", exact: true });
  await actions.getByRole("button", { name: "Copy eD2K link", exact: true }).click();
  await expect(actions.getByRole("status")).toHaveText("eD2K link copied.");
  expect(await page.evaluate(() => sessionStorage.getItem("copiedEd2kLink")))
    .toBe("ed2k://|file|Shared%20Sample.bin|4096|ffeeddccbbaa99887766554433221100|/");
  await expect(page).toHaveURL("/library");
  await actions.getByRole("button", { name: "Close actions", exact: true }).click();
  await expect(trigger).toBeFocused();
  await page.evaluate(() => Object.defineProperty(navigator, "clipboard", { value: undefined }));
  await trigger.click();
  await actions.getByRole("button", { name: "Copy eD2K link", exact: true }).click();
  await expect(actions.getByRole("textbox", { name: "eD2K link", exact: true }))
    .toHaveValue("ed2k://|file|Shared%20Sample.bin|4096|ffeeddccbbaa99887766554433221100|/");
  await actions.getByRole("button", { name: "File details", exact: true }).click();
  await expect(page).toHaveURL(detailPath);
  const detailHeading = page.getByRole("heading", { name: "Metadata", exact: true });
  const metadata = page.locator("section.panel").filter({ has: detailHeading });
  await expect(detailHeading).toBeFocused();
  await expect(metadata.getByText("Shared Sample.bin", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page).toHaveURL(detailPath);
  await expect(metadata.getByText("Shared Sample.bin", { exact: true })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL("/library");
  await expect(file).toBeVisible();
  await file.focus();
  await file.press("Enter");
  await expect(page).toHaveURL(detailPath);
  await expect(detailHeading).toBeFocused();
});
