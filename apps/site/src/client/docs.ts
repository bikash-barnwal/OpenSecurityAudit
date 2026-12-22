import { addCopyButton } from "./copy";
import { watchSections } from "./spy";

for (const block of document.querySelectorAll<HTMLPreElement>(".article pre")) {
  block.tabIndex = 0;
  addCopyButton(block);
}

const contents = [...document.querySelectorAll<HTMLAnchorElement>("[data-contents] a")];
const headings = contents.map((link) => document.getElementById(link.hash.slice(1))).filter((heading) => heading !== null);
watchSections(headings, (id) => {
  for (const link of contents) {
    if (link.hash === `#${id}`) link.setAttribute("aria-current", "true");
    else link.removeAttribute("aria-current");
  }
});
