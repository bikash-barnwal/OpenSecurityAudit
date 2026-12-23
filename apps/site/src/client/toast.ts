export type Message = "copied" | "lost" | "waiting" | "restored";

const place = document.querySelector<HTMLElement>("[data-toast]");
let timer = 0;

export function hideToast(): void {
  clearTimeout(timer);
  place?.replaceChildren();
}

/** Shows one message. It goes away after "shown" milliseconds, or stays until it is closed. */
export function showToast(message: Message, shown?: number): void {
  const template = document.querySelector<HTMLTemplateElement>(`[data-message="${message}"]`);
  if (!place || !template) return;
  clearTimeout(timer);
  place.replaceChildren(template.content.cloneNode(true));
  place.querySelector("button")?.addEventListener("click", hideToast);
  if (shown) timer = window.setTimeout(hideToast, shown);
}
