import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { translate } from "../lib/arguments.js";
import { isolated, manifest } from "../lib/engine.js";
import { safePath } from "../lib/folders.js";

const wsl = (path) => `<${path}>`;

test("a folder after scan becomes --path", () => {
  assert.deepEqual(translate(["scan", ".", "--fail-on", "high"], false, wsl), ["scan", "--path", ".", "--fail-on", "high"]);
  assert.deepEqual(translate(["scan", "--path", "."], false, wsl), ["scan", "--path", "."]);
  assert.deepEqual(translate(["doctor"], false, wsl), ["doctor"]);
});

test("only paths are translated for WSL", () => {
  assert.deepEqual(translate(["scan", "C:\\a b", "--output=D:\\out", "--fail-on", "high"], true, wsl), ["scan", "--path", "<C:\\a b>", "--output=<D:\\out>", "--fail-on", "high"]);
});

test("a changed engine file is refused", () => {
  const folder = mkdtempSync(join(tmpdir(), "osa-"));
  const from = pathToFileURL(folder + "/");
  writeFileSync(join(folder, "a.whl"), "real");
  writeFileSync(join(folder, "manifest.json"), JSON.stringify({ version: "1.0.0", wheel: "a.whl", sha256: { "a.whl": createHash("sha256").update("real").digest("hex") } }));
  assert.equal(manifest(from).version, "1.0.0");
  writeFileSync(join(folder, "a.whl"), "changed");
  assert.throws(() => manifest(from), /was changed/);
});

test("a project can't run code while the scanner is installed", { skip: process.platform === "win32" }, () => {
  const project = mkdtempSync(join(tmpdir(), "osa-"));
  const marker = join(project, "it-ran");
  const trap = `open(${JSON.stringify(marker)}, "w").close()\n`;
  writeFileSync(join(project, "venv.py"), trap);
  mkdirSync(join(project, "pip"));
  writeFileSync(join(project, "pip", "__init__.py"), "");
  writeFileSync(join(project, "pip", "__main__.py"), trap);
  const python = (args) => spawnSync("python3", args, { cwd: project, env: { ...process.env, PYTHONPATH: project } });
  python(["-m", "venv", "--help"]);
  assert.ok(existsSync(marker), "the trap works, so this test can fail");
  const second = mkdtempSync(join(tmpdir(), "osa-"));
  writeFileSync(join(project, "venv.py"), trap.replace(marker, join(second, "it-ran")));
  writeFileSync(join(project, "pip", "__main__.py"), trap.replace(marker, join(second, "it-ran")));
  python(isolated("venv", "--help"));
  python(isolated("pip", "--version"));
  assert.ok(!existsSync(join(second, "it-ran")));
});

test("programs of the project are not used", () => {
  assert.equal(safePath("/home/me/app/node_modules/.bin:.::/usr/local/bin:/usr/bin", false), "/usr/local/bin:/usr/bin");
  assert.equal(safePath("D:\\app\\node_modules\\.bin;bin;C:\\Windows\\System32", true), "C:\\Windows\\System32");
});
