"""Families of rules: the text that is the same for all rules of one kind."""

from __future__ import annotations

from dataclasses import dataclass



@dataclass(frozen=True, slots=True)
class Family:
    control: str
    expected: str
    investigate: str
    benign: str
    limits: str
    entry: str
    needs: str
    how: str
    method: str


TAINT = Family(
    control="No validation, encoding or parameter binding was seen between the input and the call.",
    expected="Outside input is bound as data, or checked against a fixed list, before it reaches this call.",
    investigate="Follow the listed path. Decide where the value must be bound as a parameter, checked against a list, or refused.",
    benign="A check in a gateway, a framework setting or a database constraint outside this repository may already stop it.",
    limits="Read from the code, not run. Reflection, generated code and calls into unknown packages are not followed.",
    entry="The request value named in the trace.", needs="The ability to send that request. See the route's login checks.",
    how="An attacker sends a crafted value in this input. It arrives at the call unchanged and is read as part of the command, query, path or page.",
    method="Data-flow analysis on the syntax tree",
)
CONFIG = Family(
    control="The setting is missing or set to an unsafe value.",
    expected="The setting is explicit and restrictive.",
    investigate="Check the value that is really deployed, then decide on the safe setting.",
    benign="A platform policy, an overlay or another file may override it when it is deployed.",
    limits="This is what the file declares. The live system was not looked at.",
    entry="Whoever can reach the deployed resource.", needs="Network access to the resource, or a foothold in a neighbouring one.",
    how="The attacker uses the open or over-privileged setting directly, or to go further after another break-in.",
    method="Parsed configuration check",
)
CODE = Family(
    control="The safe option is not used at this call.",
    expected="The security-relevant option is set explicitly to its safe value.",
    investigate="Check how this code is used in production and whether the unsafe behaviour is intended.",
    benign="It may be development-only code, or the value may be harmless in this place.",
    limits="Judged from this call and the code around it.",
    entry="Any user of the affected feature.", needs="Depends on where the code is reachable.",
    how="The attacker relies on the missing protection, for example by forging, replaying or reading the value.",
    method="Syntax-tree check",
)
ACCESS = Family(
    control="No login, role or ownership check was found for this operation.",
    expected="The server checks who is calling, and that this caller may touch this object, on every request.",
    investigate="Confirm whether a gateway, shared middleware or a database policy enforces this. If not, define the rule and where it belongs.",
    benign="The route may be public on purpose, or the check may live in a gateway or in database row policies outside this repository.",
    limits="Static analysis can't know the business rule. Runtime proof needs two test identities.",
    entry="The HTTP route named above.", needs="A network path to the route, and for ownership gaps any ordinary account.",
    how="The attacker calls the route directly, or changes the identifier to one that belongs to somebody else.",
    method="Route and access-control map from the syntax tree",
)
SECRET = Family(
    control="The value is stored in the code or in a file in the repository.",
    expected="Secrets come from a secret manager or the environment, and are never in the repository.",
    investigate="Find out whether the value is live, rotate it if it is, and check the history for older copies.",
    benign="It may be a placeholder, a revoked key or a test value.",
    limits="The value was not tried against any service.",
    entry="Anyone who can read the repository, a build artefact or its history.", needs="Read access to the code.",
    how="The reader copies the value and uses it directly.",
    method="Format match and randomness check, with the value redacted",
)
SUPPLY = Family(
    control="The dependency isn't fixed to a known, verified version.",
    expected="Dependencies are locked, verified by hash and free of known flaws.",
    investigate="Check whether the affected feature is used and plan the version change.",
    benign="The vulnerable part may not be used by this application.",
    limits="Version match only, unless reachability is stated. This isn't proof of an exploitable application.",
    entry="Depends on the package and on how the application uses it.", needs="The vulnerable feature must be reachable.",
    how="The attacker uses the published flaw in the package, if the application exposes that feature.",
    method="Manifest and lockfile check against the local advisory copy",
)
INDICATOR = Family(
    control="Unexpected behaviour that deserves a person's look.",
    expected="Code that starts processes, downloads or hides text has a documented reason.",
    investigate="Read the code without running it. Find who added it, when, and why.",
    benign="Installers, build tools, packers, tests and security tools do the same things for good reasons.",
    limits="An indicator, not proof of malware. Nothing was executed.",
    entry="A developer's or build machine that runs or opens the project.", needs="Someone installs, opens or builds the project.",
    how="The code runs with that person's rights and can read their credentials or change the build.",
    method="Behaviour patterns and text checks",
)
PIPELINE = Family(
    control="The pipeline trusts input or code that an outsider can influence.",
    expected="Untrusted input never reaches a shell, and jobs hold the smallest rights they need.",
    investigate="Check who can trigger this workflow and which secrets and permissions it holds.",
    benign="Repository or organisation settings may restrict who can trigger it.",
    limits="Only the workflow file was read. Organisation settings, environments and runner setup are not visible.",
    entry="A pull request, issue, comment or third-party action.", needs="The ability to open a pull request or issue, or control of the action's repository.",
    how="The attacker puts commands in the untrusted field or action, and the runner executes them with the job's token and secrets.",
    method="Workflow file analysis",
)
LOGIC = Family(
    control="No matching check was seen in this function.",
    expected="The server decides prices, states and limits, and does it in one atomic step.",
    investigate="Walk through the business rule with someone who knows it, and test with two parallel requests in staging.",
    benign="A database constraint, a queue or an upstream service may enforce the rule.",
    limits="A lead for review, not a claim that the rule is missing.",
    entry="The operation named above.", needs="An ordinary account.",
    how="The attacker sends an unexpected value, repeats the request or sends two at the same time.",
    method="Syntax-tree heuristics",
)
SUPPRESS = Family(
    control="Part of a security check is switched off from inside the repository.",
    expected="Each suppression has an owner, a reason and an expiry date.",
    investigate="Read each suppressed line again and decide whether the reason still holds.",
    benign="Many suppressions are reviewed false alarms.",
    limits="This audit ignores the directive. Other tools in your pipeline may obey it.",
    entry="Not an entry point by itself.", needs="Not applicable.",
    how="A flaw behind the directive stays invisible to the tool that obeys it.",
    method="Directive inventory",
)
