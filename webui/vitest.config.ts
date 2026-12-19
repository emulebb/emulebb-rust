import { defineConfig } from "vitest/config";
import preact from "@preact/preset-vite";

export default defineConfig({
  plugins: [preact()],
  test: {
    environment: "jsdom",
    // WHY: Vitest's default fork pool loses suite context on Windows.
    ...(process.platform === "win32" ? { pool: "threads" as const } : {}),
    include: ["tests/unit/**/*.test.ts", "tests/unit/**/*.test.tsx"],
    restoreMocks: true,
    setupFiles: ["tests/setup.ts"]
  }
});
