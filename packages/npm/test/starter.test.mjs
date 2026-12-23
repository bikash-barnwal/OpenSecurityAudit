import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { translate } from "../lib/arguments.js";
import { manifest } from "../lib/engine.js";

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
