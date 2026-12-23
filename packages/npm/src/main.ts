#!/usr/bin/env node
import { translate } from "./arguments.js";
import { engine } from "./engine.js";
import { checkMachine, here, Problem, run, windows } from "./machine.js";

const WRONG_SETUP = 3; // the scanner uses the same code for "can't start"

try {
  checkMachine();
  const args = translate(process.argv.slice(2), windows, here);
  process.exitCode = await run(await engine(), args.length ? args : ["--help"]);
} catch (error) {
  if (!(error instanceof Problem)) throw error;
  console.error(error.message);
  process.exitCode = WRONG_SETUP;
}
