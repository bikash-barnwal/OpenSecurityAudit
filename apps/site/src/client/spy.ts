/** Reports which of the given sections is being read: the last one whose top has passed the upper third. */
export function watchSections(sections: HTMLElement[], report: (id: string) => void): void {
  if (sections.length === 0) return;
  let waiting = false;
  const check = (): void => {
    waiting = false;
    const line = innerHeight / 3;
    const atEnd = innerHeight + scrollY >= document.documentElement.scrollHeight - 2;
    const passed = sections.filter((section) => section.getBoundingClientRect().top <= line);
    const read = atEnd ? sections.at(-1) : passed.at(-1);
    report(read?.id ?? "");
  };
  const plan = (): void => {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(check);
  };
  addEventListener("scroll", plan, { passive: true });
  addEventListener("resize", plan);
  check();
}
