import { act, fireEvent, render, screen, waitFor } from "@testing-library/preact";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "../../src/app";
import { RestClient } from "../../src/api";
import { createAppearance } from "../../src/appearance";

afterEach(() => {
  window.history.replaceState(null, "", "/");
  window.sessionStorage.clear();
  vi.unstubAllGlobals();
});

it("keeps slow Logs reads useful, coalesces refreshes and cancels work while hidden", async () => {
  const media = { matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() } as unknown as MediaQueryList;
  vi.stubGlobal("matchMedia", () => media);
  window.history.replaceState(null, "", "/logs");
  window.sessionStorage.setItem("emulebb.webui.apiKey", "test-key");
  const intervals = vi.spyOn(window, "setInterval");
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  const finish: Array<() => void> = [];
  const signals: Array<AbortSignal | undefined> = [];
  vi.spyOn(RestClient.prototype, "get").mockImplementation(async <T,>(path: string, signal?: AbortSignal) => {
    if (path === "app") return { version: "test" } as T;
    if (path === "capabilities" || path === "snapshot?limit=500") return {} as T;
    if (path !== "logs?limit=300") throw new Error(`Unexpected GET ${path}`);
    const index = signals.push(signal);
    await new Promise<void>((resolve) => { finish.push(resolve); });
    return [{ message: `Log sample ${index}` }] as T;
  });
  render(<App appearance={createAppearance(document.documentElement, () => window.sessionStorage, media)} />);
  await waitFor(() => expect(intervals.mock.calls.some(([, delay]) => delay === 10_000)).toBe(true));
  expect(signals).toHaveLength(1);
  const tick = intervals.mock.calls.find(([, delay]) => delay === 10_000)?.[0];
  if (typeof tick !== "function") throw new Error("Missing visible refresh interval");
  act(() => { tick(); });
  act(() => { tick(); });
  expect(signals).toHaveLength(1);
  expect(signals[0]?.aborted).toBe(false);

  await act(async () => { finish[0](); });
  expect(await screen.findByText("Log sample 1")).toBeVisible();
  expect(signals).toHaveLength(2);
  hidden.mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  expect(signals[1]?.aborted).toBe(true);
  await act(async () => { finish[1](); });
  expect(screen.getByText("Log sample 1")).toBeVisible();
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  expect(signals).toHaveLength(3);
  await act(async () => { finish[2](); });
  expect(await screen.findByText("Log sample 3")).toBeVisible();
});
