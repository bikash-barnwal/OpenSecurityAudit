const key = "cookie-notice";
const notice = document.querySelector<HTMLElement>("[data-cookies]");

function seen(): boolean {
  try {
    return localStorage.getItem(key) !== null;
  } catch {
    return false;
  }
}

if (notice && !seen()) {
  notice.hidden = false;
  notice.querySelector("button")?.addEventListener("click", () => {
    notice.hidden = true;
    try {
      localStorage.setItem(key, "seen");
    } catch {
      // Storage is blocked. The notice stays away for this page only.
    }
  });
}
