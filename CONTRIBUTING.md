# Contributing

## How a change gets into `main`

Nobody commits to `main` directly. GitHub refuses it.

1. **Create an issue** that describes the problem or the idea. A weakness in the tool itself goes to the address in [Security](SECURITY.md), not into an issue.
2. **Open a pull request** and write `Closes #12` with the number of your issue. Without a linked issue the check `linked-issue` fails.
3. **All checks must pass.**
4. **The owner, @bikash-barnwal, reviews it.** Weaknesses and questions are written as comments on the pull request. Every comment must be resolved. A new commit needs a new review.
5. **The owner merges it.** Nobody else can approve a change.

## Set up

You need Linux or WSL 2, and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked --extra scanners --extra test
uv run opensecurityaudit doctor
uv run pytest
uv run opensecurityaudit benchmark
uvx ruff@0.15.20 check
```

- The product is written OpenSecurityAudit. Use `opensecurityaudit` only for the package, the command, the Python module and paths.
- Keep a change small and give the reason in the pull request.
- A new or changed rule needs a flawed sample and a safe one in `tests/fixtures/`.
- `tests/reference/findings.json` holds every finding on the samples. If a change alters it on purpose, run `UPDATE_REFERENCE=1 uv run pytest tests/test_reference.py` and explain the difference in the commit.
- Add a line under `Unreleased` in `CHANGELOG.md` for anything a user notices. [Releases](docs/RELEASING.md) are made from it.
- Never add real credentials or code from a private project.

Contributions are accepted under the Apache License 2.0.
