import { barColor, themeKey, type Theme } from "../data/theme";

const root = document.documentElement;
const button = document.querySelector<HTMLButtonElement>("[data-theme-switch]");
const current = (): Theme => (root.dataset.theme === "dark" ? "dark" : "light");

function show(theme: Theme): void {
  root.dataset.theme = theme;
  for (const meta of document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')) meta.content = barColor[theme];
  const label = theme === "dark" ? "Light theme" : "Dark theme";
  button?.setAttribute("aria-label", label);
  const tip = button?.querySelector("[data-tip]");
  if (tip) tip.textContent = label;
}

function saved(): string | null {
  try {
    return localStorage.getItem(themeKey);
  } catch {
    return null;
  }
}

if (button) {
  button.hidden = false;
  button.addEventListener("click", () => {
    const next: Theme = current() === "dark" ? "light" : "dark";
    show(next);
    try {
      localStorage.setItem(themeKey, next);
    } catch {
      // Storage is blocked. The choice holds for this page only.
    }
  });
}

matchMedia("(prefers-color-scheme: dark)").addEventListener("change", (event) => {
  if (!saved()) show(event.matches ? "dark" : "light");
});
show(current());
