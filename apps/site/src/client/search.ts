const dialog = document.querySelector<HTMLDialogElement>("[data-search]");
const field = dialog?.querySelector("input");

if (dialog && field) {
  const rows = [...dialog.querySelectorAll<HTMLElement>("li")];
  const nothing = dialog.querySelector<HTMLElement>("[data-nothing]");
  const list = dialog.querySelector("ul");
  const links = (): HTMLAnchorElement[] => [...dialog.querySelectorAll<HTMLAnchorElement>("li:not([hidden]) a")];

  /** 0: the title starts with the text, 1: the title has all words, 2: only the page name does. */
  const rank = (row: HTMLElement, words: string[]): number => {
    const title = row.querySelector("b")?.textContent.toLowerCase() ?? "";
    if (title.startsWith(words.join(" "))) return 0;
    return words.every((word) => title.includes(word)) ? 1 : 2;
  };

  const filter = (): void => {
    const words = field.value.toLowerCase().split(/\s+/).filter(Boolean);
    list?.append(...rows.toSorted((a, b) => rank(a, words) - rank(b, words)));
    for (const row of rows) {
      const text = row.textContent.toLowerCase();
      row.hidden = !words.every((word) => text.includes(word));
    }
    if (nothing) nothing.hidden = links().length > 0;
  };

  const open = (): void => {
    if (dialog.open) return;
    field.value = "";
    filter();
    dialog.showModal();
    field.focus();
  };

  for (const button of document.querySelectorAll<HTMLButtonElement>("[data-open-search]")) {
    button.hidden = false;
    button.addEventListener("click", open);
  }
  if (/Mac|iPhone|iPad/.test(navigator.userAgent)) {
    for (const key of document.querySelectorAll("[data-key]")) key.textContent = "⌘ K";
  }

  document.addEventListener("keydown", (event) => {
    if (event.key.toLowerCase() !== "k" || !(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
    event.preventDefault();
    if (dialog.open) dialog.close();
    else open();
  });

  field.addEventListener("input", filter);
  dialog.addEventListener("keydown", (event) => {
    const found = links();
    const at = found.findIndex((link) => link === document.activeElement);
    if (event.key === "Enter" && at < 0 && document.activeElement === field) found[0]?.click();
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const goal = event.key === "ArrowDown" ? at + 1 : at - 1;
    if (goal < 0) field.focus();
    else found[Math.min(goal, found.length - 1)]?.focus();
  });
  dialog.addEventListener("click", (event) => {
    // A click beside the panel lands on the dialog itself. A link to a place on this page must close it too.
    if (event.target === dialog || (event.target instanceof Element && event.target.closest("a, [data-close]"))) dialog.close();
  });
}
