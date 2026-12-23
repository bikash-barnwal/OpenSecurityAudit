/** Where the scanner runs: on this system, or on Windows inside WSL 2. Nothing goes through a shell. */
import { spawn, spawnSync } from "node:child_process";
import { constants, homedir } from "node:os";
import { fullPath, safePath, startFolder } from "./folders.js";
import { Problem } from "./problem.js";

const windows = process.platform === "win32";
// By full path, because Windows looks in the current folder first, and that is the project.
const WSL = `${process.env.SystemRoot ?? "C:\\Windows"}\\System32\\wsl.exe`;
process.env.PATH = safePath(process.env.PATH ?? "", windows);

const place = (program: string, args: readonly string[], folder?: string): [string, string[]] =>
  windows ? [WSL, [...(folder ? ["--cd", folder] : []), "--exec", program, ...args]] : [program, [...args]];

/** The answer of a short command, or nothing when it failed or doesn't exist. */
export function ask(program: string, ...args: string[]): string | undefined {
  const [file, list] = place(program, args);
  const answer = spawnSync(file, list, { encoding: "utf8", windowsHide: true });
  return answer.status === 0 ? answer.stdout.trim() : undefined;
}

/** Runs a command that people can watch, and gives back its exit code. With a folder it starts there, quietly. */
export function run(program: string, args: readonly string[], folder?: string): Promise<number> {
  const [file, list] = place(program, args, folder);
  return new Promise((resolve, reject) => {
    // Progress goes to stderr, so that stdout holds the scanner's answer only.
    const child = spawn(file, list, folder ? { stdio: ["ignore", 2, 2], ...(windows ? {} : { cwd: folder }) } : { stdio: "inherit" });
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

/** Goes to the folder where the person started, so that the scanner works there too. Gives nothing back when that isn't known. */
export function enterStartFolder(): string | undefined {
  if (!windows) return process.cwd();
  const start = startFolder(process.cwd(), process.env.SystemRoot ?? "C:\\Windows", process.env.INIT_CWD);
  try {
    process.chdir(start ?? homedir()); // reports must not land in the Windows folder
  } catch {
    throw new Problem(`Can't open the folder where you started: ${start ?? homedir()}`);
  }
  return start;
}

/** A path as the scanner sees it. `C:\work\app` is `/mnt/c/work/app` inside WSL. */
export function here(path: string, start: string | undefined): string {
  if (!windows) return path;
  const answer = ask("wslpath", "-a", "-u", fullPath(path, start).replaceAll("\\", "/"));
  if (!answer) throw new Problem(`WSL can't open this path: ${path}`);
  return answer;
}

export function dataFolder(): string {
  const [own, home] = windows ? [ask("printenv", "XDG_DATA_HOME"), ask("printenv", "HOME")] : [process.env.XDG_DATA_HOME, process.env.HOME];
  if (!own && !home) throw new Problem("The home folder isn't known. Set HOME and try again.");
  return `${own || `${home}/.local/share`}/opensecurityaudit-npm`;
}

export { windows };
