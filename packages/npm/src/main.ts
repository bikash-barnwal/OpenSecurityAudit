#!/usr/bin/env node
import { translate } from "./arguments.js";
import { engine } from "./engine.js";
import { checkMachine, enterStartFolder, here, run, windows } from "./machine.js";
import { Problem } from "./problem.js";

const WRONG_SETUP = 3; // the scanner uses the same code for "can't start"

try {
  checkMachine();
  const start = enterStartFolder();
  const args = translate(process.argv.slice(2), windows, (path) => here(path, start));
  process.exitCode = await run(await engine(), args.length ? args : ["--help"]);
} catch (error) {
  if (!(error instanceof Problem)) throw error;
  console.error(error.message);
  process.exitCode = WRONG_SETUP;
}
