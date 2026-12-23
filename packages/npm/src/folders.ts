/** Folders and search paths. No access to the system, so that it can be tested everywhere. */
import { win32 } from "node:path";
import { Problem } from "./problem.js";

/**
 * cmd.exe can't work in a network folder such as `\\wsl.localhost\Ubuntu\home\me\app`. It goes on in the Windows folder without a stop,
 * and npx starts everything through cmd.exe. npm remembers the real folder. Without it the answer is: not known.
 */
export function startFolder(current: string, windowsFolder: string, remembered: string | undefined): string | undefined {
  if (win32.relative(windowsFolder, current) !== "") return current;
  return remembered?.startsWith("\\\\") ? remembered : undefined;
}

/** npx puts the `node_modules/.bin` of the project in front. A project could bring its own `test` or `python3.13` there. */
export const safePath = (path: string, windows: boolean): string =>
  path
    .split(windows ? ";" : ":")
    .filter((folder) => (windows ? win32.isAbsolute(folder) : folder.startsWith("/")) && !/[\\/]node_modules([\\/]|$)/.test(folder))
    .join(windows ? ";" : ":");

export function fullPath(path: string, start: string | undefined): string {
  if (win32.isAbsolute(path)) return path;
  if (start === undefined) {
    throw new Problem(`"${path}" isn't clear here, because Windows started this command in its own folder. Write the full path, such as \\\\wsl.localhost\\Ubuntu\\home\\me\\app`);
  }
  return win32.resolve(start, path);
}
