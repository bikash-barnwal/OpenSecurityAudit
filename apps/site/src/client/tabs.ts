/** Tabs with arrow keys, after the ARIA pattern. Without this script the first panel stays readable. */
for (const box of document.querySelectorAll<HTMLElement>("[data-tabs]")) {
  const tabs = [...box.querySelectorAll<HTMLButtonElement>("[role=tab]")];

  const select = (chosen: HTMLButtonElement): void => {
    for (const tab of tabs) {
      const on = tab === chosen;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      const panel = document.getElementById(tab.getAttribute("aria-controls") ?? "");
      if (panel) panel.hidden = !on;
    }
  };

  for (const [at, tab] of tabs.entries()) {
    tab.addEventListener("click", () => {
      select(tab);
      // On a phone the panel stands below the list and may be out of sight.
      const panel = document.getElementById(tab.getAttribute("aria-controls") ?? "");
      if (panel && panel.getBoundingClientRect().top > innerHeight * 0.6) panel.scrollIntoView({ block: "center" });
    });
    tab.addEventListener("keydown", (event) => {
      const goal = { ArrowDown: at + 1, ArrowRight: at + 1, ArrowUp: at - 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[event.key];
      if (goal === undefined) return;
      event.preventDefault();
      const next = tabs.at(goal % tabs.length);
      if (!next) return;
      select(next);
      next.focus();
    });
  }
}
