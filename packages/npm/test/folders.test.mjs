import assert from "node:assert/strict";
import { test } from "node:test";
import { translate } from "../lib/arguments.js";
import { fullPath, startFolder } from "../lib/folders.js";

const project = "\\\\wsl.localhost\\Ubuntu\\home\\me\\app";

test("cmd.exe in the Windows folder: the folder that npm remembers counts", () => {
  assert.equal(startFolder("C:\\Windows", "C:\\Windows", project), project);
  assert.equal(startFolder("c:\\WINDOWS\\", "C:\\Windows", project), project);
  assert.equal(fullPath(".", project), project);
  assert.equal(fullPath("src\\api", project), `${project}\\src\\api`);
});

test("an unknown start folder refuses relative paths only", () => {
  for (const remembered of [undefined, "", "C:\\Windows", "C:\\work"]) {
    const start = startFolder("C:\\Windows", "C:\\Windows", remembered);
    assert.equal(start, undefined);
    for (const path of [".", "app", "..\\app", "C:app"]) assert.throws(() => fullPath(path, start), /full path/);
    assert.equal(fullPath("C:\\Windows", start), "C:\\Windows");
    assert.equal(fullPath(project, start), project);
  }
});

test("everywhere else the current folder counts, also below npm run", () => {
  assert.equal(startFolder("D:\\work\\app", "C:\\Windows", project), "D:\\work\\app");
  assert.equal(startFolder("C:\\Windows\\Temp", "C:\\Windows", project), "C:\\Windows\\Temp");
  assert.equal(fullPath(".", "D:\\my app"), "D:\\my app");
});

test("Linux paths go on unchanged", () => {
  const here = (path) => `<${path}>`;
  assert.deepEqual(translate(["scan", "/home/me/app"], true, here), ["scan", "--path", "/home/me/app"]);
  for (const option of ["--path", "--output", "--scope", "--dispositions", "--suite"]) {
    assert.deepEqual(translate(["scan", option, "/home/me/a b"], true, here), ["scan", option, "/home/me/a b"]);
    assert.deepEqual(translate(["scan", `${option}=/home/me`], true, here), ["scan", `${option}=/home/me`]);
    assert.deepEqual(translate(["scan", option, "//server/share"], true, here), ["scan", option, "<//server/share>"]);
    assert.deepEqual(translate(["scan", option, "C:/work"], true, here), ["scan", option, "<C:/work>"]);
  }
});
