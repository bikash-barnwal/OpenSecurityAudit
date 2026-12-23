/** Draws each tick when it is first seen. Ticks in a tab are drawn again each time the tab opens. */
const ticks = document.querySelectorAll<SVGElement>("[data-tick]");

if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
  const observer = new IntersectionObserver((entries) => {
    for (const { target, isIntersecting } of entries) {
      const repeats = target.closest("[role=tabpanel]") !== null;
      if (isIntersecting) {
        target.removeAttribute("data-wait");
        if (!repeats) observer.unobserve(target);
      } else if (repeats) target.setAttribute("data-wait", "");
    }
  }, { threshold: 0.6 });
  for (const tick of ticks) {
    tick.setAttribute("data-wait", "");
    observer.observe(tick);
  }
}
