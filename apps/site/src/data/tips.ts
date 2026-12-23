import type { Shape } from "../components/Glyph.astro";

/** A tip shows how something works in three small pictures. "end" says how the story ends. */
export interface TipStory {
  title: string;
  steps: readonly { icon: Shape; label: string }[];
  end: "bad" | "good";
  note: string;
}

/** In the order of the areas in checks.ts. */
export const areaTips: readonly TipStory[] = [
  { title: "Your own code", steps: [{ icon: "person", label: "Input" }, { icon: "code", label: "Your code" }, { icon: "database", label: "Database" }], end: "bad", note: "Follows input until it does harm." },
  { title: "Packages", steps: [{ icon: "box", label: "Package" }, { icon: "list", label: "Flaw list" }, { icon: "alert", label: "Match" }], end: "bad", note: "Eight package systems, checked offline." },
  { title: "Secrets", steps: [{ icon: "file", label: "File" }, { icon: "key", label: "Key found" }, { icon: "hidden", label: "Masked" }], end: "good", note: "The report never shows the secret." },
  { title: "Pipelines", steps: [{ icon: "person", label: "Stranger" }, { icon: "pipe", label: "Pipeline" }, { icon: "key", label: "Secrets" }], end: "bad", note: "GitHub Actions and GitLab jobs." },
  { title: "Cloud and containers", steps: [{ icon: "file", label: "Settings" }, { icon: "open", label: "Left open" }, { icon: "globe", label: "Internet" }], end: "bad", note: "Docker, Kubernetes, Terraform, nginx." },
  { title: "AI tools", steps: [{ icon: "file", label: "Hidden text" }, { icon: "spark", label: "AI agent" }, { icon: "terminal", label: "Command" }], end: "bad", note: "Hooks, MCP servers and prompts." },
];

export const installTips = {
  checked: { title: "Every download is checked", steps: [{ icon: "download", label: "Download" }, { icon: "hash", label: "SHA-256" }, { icon: "check", label: "Same" }], end: "good", note: "A file that differs is refused." },
  offline: { title: "Your code stays offline", steps: [{ icon: "globe", label: "npm, PyPI" }, { icon: "download", label: "Tools only" }, { icon: "laptop", label: "You" }], end: "good", note: "Tools come in. Your code never goes out." },
  version: { title: "You choose the version", steps: [{ icon: "folder", label: "1.2.0" }, { icon: "folder", label: "1.2.1" }, { icon: "check", label: "Your pick" }], end: "good", note: "Each version has its own folder." },
} as const satisfies Record<string, TipStory>;
