/** Puts the player in the place of the picture when someone starts the film, or a part of it. */
const box = document.querySelector<HTMLElement>("[data-film]");

if (box) {
  const links = [...box.querySelectorAll<HTMLAnchorElement>("[data-at]")];
  const parts = links.filter((link) => !link.classList.contains("screen"));
  let player: HTMLVideoElement | undefined;

  const build = (): HTMLVideoElement => {
    const video = document.createElement("video");
    video.controls = true;
    video.playsInline = true;
    video.src = box.dataset.film ?? "";
    video.setAttribute("aria-label", "How OpenSecurityAudit works");
    // The words are in the picture already, so this track is there for those who want it larger.
    const track = document.createElement("track");
    track.kind = "captions";
    track.srclang = "en";
    track.label = "English";
    track.src = box.dataset.captions ?? "";
    video.append(track);
    video.addEventListener("timeupdate", () => {
      const now = parts.filter((part) => Number(part.dataset.at) <= video.currentTime + 0.2).at(-1);
      for (const part of parts) part.toggleAttribute("aria-current", false);
      now?.setAttribute("aria-current", "true");
    });
    box.querySelector(".screen")?.replaceWith(video);
    return video;
  };

  for (const link of links) {
    link.addEventListener("click", (event) => {
      if (event.ctrlKey || event.metaKey || event.shiftKey) return;
      event.preventDefault();
      player ??= build();
      player.currentTime = Number(link.dataset.at);
      player.focus();
      void player.play().catch(() => undefined);
    });
  }
}
