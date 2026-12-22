# Contributing

You need Linux or WSL 2, and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked --extra scanners --extra test
uv run opensecurityaudit doctor
uv run pytest
uv run opensecurityaudit benchmark
uvx ruff@0.15.20 check
```

- The product is written OpenSecurityAudit. Use `opensecurityaudit` only for the package, the command, the Python module and paths.
- Keep a change small and give the reason in the commit message.
- A new or changed rule needs a flawed sample and a safe one in `tests/fixtures/`.
- `tests/reference/findings.json` holds every finding on the samples. If a change alters it on purpose, run `UPDATE_REFERENCE=1 uv run pytest tests/test_reference.py` and explain the difference in the commit.
- Add a line under `Unreleased` in `CHANGELOG.md` for anything a user notices. [Releases](docs/RELEASING.md) are made from it.
- Never add real credentials or code from a private project.

Contributions are accepted under the Apache License 2.0.
