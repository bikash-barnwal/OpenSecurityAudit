import { watchSections } from "./spy";

const dock = document.querySelector<HTMLElement>("[data-dock]");

if (dock) {
  const items = [...dock.querySelectorAll<HTMLElement>("[data-item]")];
  const visible = (): HTMLElement[] => items.filter((item) => !item.hidden);
  let active = items.find((item) => item.hasAttribute("aria-current"));

  const moveLens = (item: HTMLElement | undefined): void => {
    dock.toggleAttribute("data-lens", Boolean(item));
    if (item) dock.style.setProperty("--lens", `${item.offsetLeft}px`);
  };

  const activate = (item: HTMLElement | undefined): void => {
    if (item === active) return;
    active?.removeAttribute("aria-current");
    item?.setAttribute("aria-current", "true");
    active = item;
    if (!dock.matches(":hover, :focus-within")) moveLens(active);
  };

  for (const item of items) {
    item.addEventListener("pointerenter", () => moveLens(item));
    item.addEventListener("focus", () => moveLens(item));
  }
  dock.addEventListener("pointerleave", () => moveLens(active));
  dock.addEventListener("focusout", () => moveLens(active));

  dock.addEventListener("keydown", (event) => {
    const row = visible();
    const at = row.findIndex((item) => item === document.activeElement);
    const goal = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: row.length - 1 }[event.key];
    if (goal === undefined || at < 0) return;
    event.preventDefault();
    row.at(goal % row.length)?.focus();
  });

  // On the start page the dock follows the section that is being read.
  const spots = items.filter((item) => item.dataset.section !== undefined);
  if (location.pathname === "/") {
    const sections = spots.map((item) => document.getElementById(item.dataset.section ?? "")).filter((section) => section !== null);
    watchSections(sections, (id) => activate(spots.find((item) => item.dataset.section === id) ?? spots[0]));
  }
  moveLens(active);
}
