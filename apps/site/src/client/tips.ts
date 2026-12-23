/** Opens a tip while the mouse is on its question mark. A click keeps it open until something else is clicked. */
const linger = 140;

/** TypeScript 5.9 does not know the "source" option yet. It ties the tip to its question mark. */
type ShowFrom = (options: { source: HTMLElement }) => void;

for (const button of document.querySelectorAll<HTMLButtonElement>("[data-tip-for]")) {
  const tip = document.getElementById(button.dataset.tipFor ?? "");
  if (!tip || !("showPopover" in tip)) continue;
  let pinned = false;
  let timer = 0;
  const isOpen = (): boolean => tip.matches(":popover-open");

  const open = (): void => {
    clearTimeout(timer);
    if (!isOpen()) (tip.showPopover as ShowFrom).call(tip, { source: button });
  };
  const leave = (event: PointerEvent): void => {
    if (event.pointerType !== "mouse" || pinned) return;
    clearTimeout(timer);
    timer = window.setTimeout(() => isOpen() && tip.hidePopover(), linger);
  };

  for (const part of [button, tip]) {
    part.addEventListener("pointerenter", (event) => event.pointerType === "mouse" && open());
    part.addEventListener("pointerleave", leave);
  }
  button.addEventListener("click", () => {
    pinned = true;
  });
  tip.addEventListener("toggle", () => {
    const shown = isOpen();
    button.toggleAttribute("data-open", shown);
    if (!shown) {
      pinned = false;
      return;
    }
    // The offset is measured without the opening animation, which changes the size for a moment.
    const from = button.getBoundingClientRect();
    const box = tip.getBoundingClientRect();
    const left = box.left + (box.width - tip.offsetWidth) / 2;
    const middle = from.left + from.width / 2 - left;
    if (middle < 0 || middle > tip.offsetWidth) return;
    tip.style.setProperty("--notch", `${Math.min(Math.max(middle, 18), tip.offsetWidth - 18)}px`);
    tip.dataset.side = box.top > from.top ? "below" : "above";
  });
}
