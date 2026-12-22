import { version } from "../lib/release";
import { product } from "./product";

/** These work today for people who can open the repository. */
export const commands = [
  { task: "Make a place for it", line: "python3 -m venv ~/osa && . ~/osa/bin/activate" },
  { task: "Install", line: `pip install "opensecurityaudit[scanners] @ git+${product.repository}@v${version}"` },
  { task: "Check your machine", line: "opensecurityaudit doctor" },
  { task: "Scan this folder", line: "opensecurityaudit scan --path ." },
  { task: "Stop a build on serious findings", line: "opensecurityaudit scan --path . --fail-on high" },
] as const;

/** Not published yet. No copy button: until we own the npm name, a stranger's package could answer. */
export const planned = [
  { task: "Open the interface", line: "npx opensecurityaudit" },
  { task: "Scan this folder", line: "npx opensecurityaudit scan ." },
] as const;
