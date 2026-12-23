# Versions and releases

Every commit on `main` is checked by GitHub. Vercel builds the website from every commit, and puts `main` online. A new version of the scanner appears only when you change the version number.

## Make a new version

1. In `src/opensecurityaudit/__init__.py`, change `__version__`. This is the only place that holds the number.
2. In `CHANGELOG.md`, move the lines below `Unreleased` under a new heading with that number, such as `## 1.2.0`.
3. Open a pull request with both. `main` takes no direct commits, see [Contributing](../CONTRIBUTING.md).

After the merge, when all checks pass, GitHub sets the tag `v1.2.0`, builds the files, and publishes a release with the changes and checksums. The website shows the new number by itself. If the changelog has no entry for the version, the release stops with a message.

## Which number to choose

| Change | Example |
|---|---|
| Only fixes | 1.1.0 → 1.1.1 |
| New checks or features, old commands still work | 1.1.0 → 1.2.0 |
| Something that users rely on stops working or changes its form | 1.1.0 → 2.0.0 |

A published version is never changed. If it has a mistake, make the next one.

## Use a certain version

```bash
gh release list --repo bikash-barnwal/OpenSecurityAudit
gh release download v1.1.0 --repo bikash-barnwal/OpenSecurityAudit
sha256sum --check SHA256SUMS
pip install "opensecurityaudit-1.1.0-py3-none-any.whl[scanners]"
```

PyPI and npm come later.

## Undo a bad website version

Open the project on Vercel, choose the last good deployment, and select "Instant Rollback". Then fix the mistake with a pull request.
