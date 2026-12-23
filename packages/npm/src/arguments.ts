const DRIVE = /^[A-Za-z]:[\\/]/;
const TAKES_PATH = new Set(["--path", "--output", "--scope", "--dispositions", "--suite"]);

/** `scan .` is short for `scan --path .`. Windows paths are translated, everything else goes on unchanged. */
export function translate(given: readonly string[], windows: boolean, here: (path: string) => string): string[] {
  const args = [...given];
  if (args[0] === "scan" && args[1] && !args[1].startsWith("-")) args.splice(1, 0, "--path");
  if (!windows) return args;
  return args.map((arg, at) => {
    const [, option, value] = /^(--[a-z-]+)=(.*)$/.exec(arg) ?? [];
    if (option && value && TAKES_PATH.has(option)) return `${option}=${here(value)}`;
    return DRIVE.test(arg) || TAKES_PATH.has(args[at - 1] ?? "") ? here(arg) : arg;
  });
}
