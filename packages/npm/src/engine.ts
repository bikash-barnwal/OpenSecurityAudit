/** Installs the scanner on first use. The scanner itself is in this package. Its Python packages come from PyPI, each with a fixed hash. */
import { createHash } from "node:crypto";
import { readFileSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { ask, dataFolder, here, run } from "./machine.js";
import { Problem } from "./problem.js";

type Manifest = { version: string; wheel: string; sha256: Record<string, string> };

const folder = new URL("../engine/", import.meta.url);
const PYTHONS = ["python3.13", "python3.12", "python3"];
const NEUTRAL = "/"; // set-up steps never start in the project: Python would load a venv.py or a pip folder from there

/** The arguments that start a Python module. -I leaves out the current folder and PYTHONPATH, so the project can't slip in code. */
export const isolated = (module: string, ...args: string[]): string[] => ["-I", "-m", module, ...args];

/** The files in the package, after a check that nobody changed them. */
export function manifest(from: URL = folder): Manifest {
  const listed = JSON.parse(readFileSync(new URL("manifest.json", from), "utf8")) as Manifest;
  for (const [name, wanted] of Object.entries(listed.sha256)) {
    const found = createHash("sha256").update(readFileSync(new URL(name, from))).digest("hex");
    if (found !== wanted) throw new Problem(`${name} was changed after the release. Install the package again.`);
  }
  return listed;
}

function findPython(): string {
  for (const name of PYTHONS) {
    const [major, minor] = (ask(name, "-I", "-c", "import sys; print(*sys.version_info[:2])") ?? "").split(" ").map(Number);
    if (major === 3 && minor !== undefined && minor >= 12) return name;
  }
  throw new Problem("Python 3.12 or newer is needed. On Ubuntu 24.04 and newer: sudo apt install python3 python3-venv");
}

async function step(program: string, args: string[], problem: string): Promise<void> {
  if ((await run(program, args, NEUTRAL)) !== 0) throw new Problem(problem);
}

/** The path of the scanner's command. Later starts find it ready and need no internet. */
export async function engine(): Promise<string> {
  const { version, wheel, sha256 } = manifest();
  const home = `${dataFolder()}/${version}`;
  const command = `${home}/bin/opensecurityaudit`;
  const mark = `${home}/installed-${sha256[wheel]?.slice(0, 16)}`;
  if (ask("test", "-f", mark) !== undefined) return command;

  const python = findPython();
  const file = (name: string) => here(fileURLToPath(new URL(name, folder)), undefined);
  // Not console.error: once Node has opened a pipe itself, wsl.exe crashes on the same pipe.
  writeSync(2, `First use of version ${version}: installing the scanner to ${home}\nThis downloads about 100 MB from pypi.org and needs about 460 MB of space.\n\n`);
  await step(python, isolated("venv", "--clear", home), "Python couldn't make a separate environment. On Ubuntu: sudo apt install python3-venv");
  const pip = isolated("pip", "install", "--quiet", "--disable-pip-version-check", "--no-input");
  await step(`${home}/bin/python`, [...pip, "--require-hashes", "--only-binary", ":all:", "-r", file("requirements.txt")], "The Python packages couldn't be installed. See the message above.");
  await step(`${home}/bin/python`, [...pip, "--no-deps", "--no-index", file(wheel)], "The scanner couldn't be installed. See the message above.");
  await step("touch", [mark], `Can't write to ${home}`);
  return command;
}
