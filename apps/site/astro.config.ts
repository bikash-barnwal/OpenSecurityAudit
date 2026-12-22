import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://opensecurityaudit.vercel.app",
  devToolbar: { enabled: false },
  // The content security policy allows no inline code, so everything goes into files.
  build: { inlineStylesheets: "never" },
  vite: { build: { assetsInlineLimit: 0, sourcemap: false } },
});
