#!/usr/bin/env bash
# Builds the npm package from the wheel in dist/ to dist/npm/. Run scripts/release.sh build first. It publishes nothing.
set -euo pipefail

version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src/opensecurityaudit/__init__.py)
wheel="opensecurityaudit-$version-py3-none-any.whl"
stage=dist/npm/package
rm -rf dist/npm && mkdir -p "$stage/engine"

(cd packages/npm && npm ci --ignore-scripts --no-audit --no-fund && npm test)
cp -r packages/npm/lib packages/npm/README.md LICENSE NOTICE THIRD_PARTY_NOTICES.md "$stage/"
cp "dist/$wheel" "$stage/engine/"
uv export --locked --no-dev --extra scanners --no-emit-project --format requirements.txt --quiet --output-file "$stage/engine/requirements.txt"

VERSION=$version WHEEL=$wheel STAGE=$stage node --input-type=module -e '
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
const { VERSION: version, WHEEL: wheel, STAGE: stage } = process.env;
const { scripts, devDependencies, ...shipped } = JSON.parse(readFileSync("packages/npm/package.json", "utf8"));
writeFileSync(`${stage}/package.json`, JSON.stringify({ ...shipped, version }, null, 2) + "\n");
const digest = (name) => createHash("sha256").update(readFileSync(`${stage}/engine/${name}`)).digest("hex");
const sha256 = Object.fromEntries([wheel, "requirements.txt"].map((name) => [name, digest(name)]));
writeFileSync(`${stage}/engine/manifest.json`, JSON.stringify({ version, wheel, sha256 }, null, 2) + "\n");
'
(cd "$stage" && npm pack --pack-destination ..)
