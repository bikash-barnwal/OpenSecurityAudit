import type { MarkdownInstance } from "astro";
import { docs } from "../data/docs";
import { sections } from "../data/product";

const files = import.meta.glob<MarkdownInstance<Record<string, unknown>>>("../pages/docs/*.md", { eager: true });

const pages = docs.flatMap(({ title, href, file }) => {
  const source = files[`../pages/docs/${file}.md`];
  if (!source) throw new Error(`Docs page ${file}.md is missing`);
  const headings = source.getHeadings().filter(({ depth }) => depth === 2 || depth === 3);
  return [
    { title, page: "Docs", href },
    ...headings.map(({ text, slug }) => ({ title: text, page: title, href: `${href}#${slug}` })),
  ];
});

/** Everything the search can open: parts of the start page, docs pages and their headings. */
export const places = [...sections.map(({ id, label }) => ({ title: label, page: "Start page", href: `/#${id}` })), { title: "Sample report", page: "Real result of a scan", href: "/sample/" }, ...pages];
