import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// The build always starts in apps/site, here and on Vercel.
const root = resolve(process.cwd(), "../..");
const read = (path: string): string => readFileSync(resolve(root, path), "utf8");

export interface Release {
  version: string;
  changes: string[];
}

function currentVersion(): string {
  const found = /__version__ = "(\d+\.\d+\.\d+)"/.exec(read("src/opensecurityaudit/__init__.py"));
  if (!found?.[1]) throw new Error("No version found in the engine");
  return found[1];
}

function releases(): Release[] {
  return read("CHANGELOG.md")
    .split(/^## /m)
    .slice(1)
    .map((part) => {
      const [version = "", ...rows] = part.split("\n");
      const text = rows.map((row) => row.trim()).filter(Boolean);
      return { version: version.trim(), changes: text.map((row) => row.replace(/^- /, "")) };
    })
    .filter((release) => /^\d+\.\d+\.\d+$/.test(release.version));
}

export const version = currentVersion();
export const history = releases();
