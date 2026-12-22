import { defineConfig } from "@playwright/test";

const url = "http://127.0.0.1:43217";

export default defineConfig({
  testDir: "tests",
  fullyParallel: true,
  use: { baseURL: url, channel: "chrome" },
  webServer: { command: "npm run preview -- --host 127.0.0.1 --port 43217", url },
});
