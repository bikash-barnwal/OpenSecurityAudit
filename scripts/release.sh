#!/usr/bin/env bash
# release.sh build    builds the package and tries it. Needs no token.
# release.sh publish  makes a GitHub release from dist/ when the version in the code has none yet. Any other commit changes nothing.
set -euo pipefail

version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src/opensecurityaudit/__init__.py)
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "The version '$version' doesn't have the form 1.2.3." >&2
  exit 1
fi

if [[ ${1:-} == build ]]; then
  uv build --out-dir dist
  installed=$(uv run --isolated --no-project --with "dist/opensecurityaudit-$version-py3-none-any.whl" opensecurityaudit version)
  [[ $installed == "OpenSecurityAudit $version,"* ]]
  (cd dist && rm -f .gitignore && sha256sum -- * > SHA256SUMS)
  exit 0
elif [[ ${1:-} != publish ]]; then
  echo "Usage: scripts/release.sh build|publish" >&2
  exit 1
fi

tag="v$version"
if gh api "repos/$GH_REPO/git/ref/tags/$tag" --silent 2>/dev/null; then
  echo "$tag exists already, so there is nothing to release."
  exit 0
fi

notes=$(awk -v head="## $version" '$0 == head {on = 1; next} /^## / {on = 0} on' CHANGELOG.md)
if [[ -z ${notes//[[:space:]]/} ]]; then
  echo "CHANGELOG.md has no entries below '## $version'." >&2
  exit 1
fi

(cd dist && sha256sum --check --quiet SHA256SUMS)
printf '%s\n' "$notes" > notes.md
gh release create "$tag" dist/* --target "$GITHUB_SHA" --title "OpenSecurityAudit $version" --notes-file notes.md
