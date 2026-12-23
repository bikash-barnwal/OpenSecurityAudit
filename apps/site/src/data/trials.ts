import type { Shape } from "../components/Glyph.astro";
import { product } from "./product";

/** What a visitor can try in the drawing of the sandbox. "side" is the wall that stops it. */
interface Trial {
  id: string;
  label: string;
  icon: Shape;
  side: "left" | "right";
  why: string;
  proof: string;
  href: string;
}

const files = `${product.repository}/blob/main`;

export const trials: readonly Trial[] = [
  { id: "try-upload", label: "Upload your code", icon: "cloud", side: "right", why: "No network inside.", proof: "Tested before every scan", href: `${files}/docs/SECURITY-MODEL.md` },
  { id: "try-change", label: "Change your code", icon: "file", side: "left", why: "Your folder is read-only.", proof: "Same digest before and after", href: "/sample/" },
  { id: "try-run", label: "Run your code", icon: "terminal", side: "left", why: "Files are only read as text.", proof: "Tested with hostile projects", href: `${files}/tests/test_hostile.py` },
];
