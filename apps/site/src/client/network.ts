import { showToast } from "./toast";

const retry = 3000;
const patience = 5000;
let lost = false;
let timer = 0;

/** "online" only means that a cable or Wi-Fi is there. A small picture from this site proves that the site can be reached. */
function reachable(): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = new Image();
    const stop = window.setTimeout(() => resolve(false), patience);
    const answer = (found: boolean) => (): void => {
      clearTimeout(stop);
      resolve(found);
    };
    probe.onload = answer(true);
    probe.onerror = answer(false);
    probe.src = `/logo.svg?check=${Date.now()}`;
  });
}

async function reconnect(): Promise<void> {
  clearTimeout(timer);
  if (!lost || !navigator.onLine) return;
  showToast("waiting");
  const found = await reachable();
  if (!lost || !navigator.onLine) return;
  if (found) {
    lost = false;
    showToast("restored", 4000);
  } else timer = window.setTimeout(() => void reconnect(), retry);
}

function lose(): void {
  clearTimeout(timer);
  lost = true;
  showToast("lost");
}

addEventListener("offline", lose);
addEventListener("online", () => void reconnect());
if (!navigator.onLine) lose();
