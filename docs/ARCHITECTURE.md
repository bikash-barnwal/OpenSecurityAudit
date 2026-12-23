# Architecture

```mermaid
flowchart LR
  T["Your code, read-only"] --> W
  subgraph S["Sandbox: no network, no home folder, no credentials"]
    W["Read files and list what is there"] --> A["Own engines and rules"]
    W --> X["Optional scanners on a copy with neutral names"]
    A --> R["Mask secrets"]
    X --> R
  end
  D["Local flaw lists"] --> A
  R --> N["Join, rate, find attack paths"]
  N --> L["Optional live checks through one gate"]
  N --> O["Report folder"]
  L --> O
```

| Stage in the plan | Code |
|---|---|
| 0 Control | `cli.py`, `audit.py`, `settings.py`, `sandbox/` |
| 1 Discovery and suppressions | `discover/` |
| 2 Analysis | `worker.py`, `analyzers/`, `engines/`, `adapters/`, `rules/flow.yml`, `sca/` |
| 3 Join and rate | `normalise.py`, `dispositions.py` |
| 4 Graph and attack paths | `graph.py`, five steps at most |
| 5 Live checks | `runtime/scope.py`, `runtime/gate.py`, `runtime/checks.py` |
| 6 Report | `report/`, `coverage.py`, `compare.py`, `store.py` |

## How data flows

1. The parent takes a digest of the folder and starts one confined process.
2. That process locks itself in, tries to break out, and reads nothing unless the attempts fail.
3. It reads each file once. Links are listed and not followed. Git objects are read by a library.
4. Engines return raw results. A last gate inside the sandbox masks secrets and removes control characters.
5. The parent only gets that cleaned JSON. It joins equal results, rates them and writes the files.
6. The parent takes the digest again. A difference makes the audit incomplete.

## Engines

- **Python**: data flow across files, with models for Flask, Django and FastAPI. `python_guards.py` and `python_django.py` work out which routes need a login.
- **JavaScript and TypeScript**: data flow across files on tree-sitter, with models for Express, Hono, Fastify, Koa, Elysia, NestJS, Next.js and browser code.
- **Go, Java, PHP, Ruby, C#**: own rules on Semgrep or Opengrep, inside one function.
- **Cloud**: Terraform, CloudFormation, SAM, Serverless Framework and CDK become one model of AWS resources, and the checks read only that model.
- **Packages**: own matcher on the OSV format for npm, PyPI, Maven, Go, RubyGems, crates.io, Packagist and NuGet.
- **Bandit and zizmor** add a second opinion.

## Add a rule

1. Add the record to `core/registry.py`, its fix steps to `core/remedies.py` and its attack story to `core/scenarios.py`.
2. Report it from a file in `analyzers/`, or write a flow rule in `rules/flow.yml`.
3. Add a flawed sample with `expect: rule.id` and a safe one in `tests/fixtures/`. The tests fail without both.
