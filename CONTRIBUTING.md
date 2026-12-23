# Contributing

## How a change gets into `main`

Nobody commits to `main` directly, not even the owner. GitHub refuses it.

1. **Issue.** Found a flaw, or have a fix, a suggestion or a new feature? Create an issue first. A weakness that could be used against users of this tool goes to the address in [Security](SECURITY.md) instead.
2. **Documentation.** Write in the issue what the problem is, what will change, how to check it and what the risks are.
3. **The owner reads the documentation**, @bikash-barnwal, and sets the label `approved`. If the text changes later, it needs a new approval.
4. **Pull request.** It does what the documentation says and nothing else. Write `Closes #12` with the number of the issue. The check `linked-issue` fails without an approved issue.
5. **The owner reviews the pull request** and writes a comment for each problem.
6. **The author fixes every comment** and answers it. A new commit needs a new review.
7. **The owner reviews again and merges**, when all checks pass and all comments are resolved.

If the issue was approved after the pull request was opened, run the check `linked-issue` again.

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
