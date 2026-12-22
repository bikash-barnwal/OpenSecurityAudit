import { themeKey } from "../data/theme";

/** Runs in the page head before anything is drawn, so that the wrong theme never flashes up. */
function applyTheme(key: string): void {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(key);
  } catch {
    // Storage is blocked. The system's theme is used.
  }
  const system = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.documentElement.dataset.theme = saved === "light" || saved === "dark" ? saved : system;
}

export const GET = (): Response =>
  new Response(`(${applyTheme.toString()})(${JSON.stringify(themeKey)});`, { headers: { "Content-Type": "text/javascript" } });
