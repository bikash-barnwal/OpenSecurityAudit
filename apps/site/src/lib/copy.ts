const shown = 2000;

function selectText(element: Element): void {
  getSelection()?.selectAllChildren(element);
}

async function copy(button: HTMLButtonElement): Promise<void> {
  const row = button.closest("[data-command]");
  const code = row?.querySelector("code");
  const status = row?.querySelector("[role=status]");
  if (!code || !status) return;
  try {
    await navigator.clipboard.writeText(code.textContent.trim());
    button.dataset.state = "done";
    status.textContent = "Copied";
  } catch {
    // The browser refused, so mark the text for Ctrl+C.
    selectText(code);
    status.textContent = "Press Ctrl+C";
  }
  setTimeout(() => {
    delete button.dataset.state;
    status.textContent = "";
  }, shown);
}

for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-copy]")) {
  button.hidden = false;
  button.addEventListener("click", () => void copy(button));
}
