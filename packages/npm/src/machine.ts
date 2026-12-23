/** Where the scanner runs: on this system, or on Windows inside WSL 2. Nothing goes through a shell. */
import { spawn, spawnSync } from "node:child_process";
import { constants } from "node:os";

const windows = process.platform === "win32";

export class Problem extends Error {}

const place = (program: string, args: readonly string[]): [string, string[]] =>
  windows ? ["wsl.exe", ["--exec", program, ...args]] : [program, [...args]];

/** The answer of a short command, or nothing when it failed or doesn't exist. */
export function ask(program: string, ...args: string[]): string | undefined {
  const [file, list] = place(program, args);
  const answer = spawnSync(file, list, { encoding: "utf8", windowsHide: true });
  return answer.status === 0 ? answer.stdout.trim() : undefined;
}

/** Runs a command that people can watch, and gives back its exit code. */
export function run(program: string, args: readonly string[], quiet = false): Promise<number> {
  const [file, list] = place(program, args);
  return new Promise((resolve, reject) => {
    // Progress goes to stderr, so that stdout holds the scanner's answer only.
    const child = spawn(file, list, { stdio: quiet ? ["ignore", 2, 2] : "inherit" });
    const forward = (signal: NodeJS.Signals) => child.kill(signal);
    process.on("SIGTERM", forward).on("SIGINT", () => {}); // Ctrl+C reaches the child by itself
    child.on("error", reject);
    child.on("exit", (code, signal) => {
      process.off("SIGTERM", forward);
      resolve(code ?? 128 + (signal ? constants.signals[signal] : 1));
    });
  });
}

export function checkMachine(): void {
  if (windows && ask("uname") !== "Linux") {
    throw new Problem("On Windows the scanner needs WSL 2. Install it with: wsl --install\nThen restart the computer and try again.");
  }
}

/** A path as the scanner sees it. `C:\work\app` is `/mnt/c/work/app` inside WSL. */
export function here(path: string): string {
  if (!windows) return path;
  const answer = ask("wslpath", "-a", "-u", path.replaceAll("\\", "/"));
  if (!answer) throw new Problem(`WSL can't open this path: ${path}`);
  return answer;
}

export function dataFolder(): string {
  const [own, home] = windows ? [ask("printenv", "XDG_DATA_HOME"), ask("printenv", "HOME")] : [process.env.XDG_DATA_HOME, process.env.HOME];
  if (!own && !home) throw new Problem("The home folder isn't known. Set HOME and try again.");
  return `${own || `${home}/.local/share`}/opensecurityaudit-npm`;
}

export { windows };
