import { showToast } from "./toast";

const shown = 2000;

async function copy(button: HTMLButtonElement): Promise<void> {
  const row = button.closest("[data-command]");
  const code = row?.querySelector("code");
  const status = row?.querySelector("[role=status]");
  if (!code || !status) return;
  try {
    await navigator.clipboard.writeText(code.textContent.trim());
    button.dataset.state = "done";
    showToast("copied", 5000);
  } catch {
    // The browser refused, so mark the text for Ctrl+C.
    getSelection()?.selectAllChildren(code);
    status.textContent = "Press Ctrl+C";
  }
  setTimeout(() => {
    delete button.dataset.state;
    status.textContent = "";
  }, shown);
}

function activate(button: HTMLButtonElement): void {
  button.hidden = false;
  button.addEventListener("click", () => void copy(button));
}

/** Wraps a code block and puts a copy of the page's button template on it. */
export function addCopyButton(block: HTMLPreElement): void {
  const template = document.querySelector<HTMLTemplateElement>("[data-copy-template]");
  const tools = template?.content.cloneNode(true);
  if (!(tools instanceof DocumentFragment)) return;
  const frame = document.createElement("div");
  frame.className = "code-frame";
  frame.dataset.command = "";
  block.replaceWith(frame);
  frame.append(block, tools);
  const button = frame.querySelector("button");
  if (button) activate(button);
}

for (const button of document.querySelectorAll<HTMLButtonElement>("button[data-copy]")) activate(button);
