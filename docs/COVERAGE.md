# Coverage and limits

158 rules in 23 domains. Every report has the state of each domain, language and step in section 4 and in `coverage.json`.

## Languages

| Depth | Languages | What is followed |
|---|---|---|
| Full | Python, JavaScript, TypeScript | Values across files, routes and login checks |
| Partial | Go, Java, PHP, Ruby, C# | Values inside one function. No route map. Needs semgrep or opengrep |
| Patterns | Kotlin, Rust, Swift, Scala, C, C++, Vue, Svelte, HTML | Single lines and short blocks |
| Settings only | Shell, SQL, Terraform, PowerShell, Firebase rules | Settings, secrets, malware signs |
| Unsupported | All others | Secrets, malware signs and packages |

## What it can't see

- **Business rules.** It can't know who may see which record. It lists places without an owner check, and `active-staging` tests the ones you name.
- **What happens outside the code.** Gateways, cloud settings, database rules made by hand, organisation settings.
- **Memory safety.** Risky C calls are listed. There is no fuzzing and no sanitizer.
- **Binary files and app packages.** They are listed and not opened.
- **Container images.** Dockerfiles are read, images are not pulled.
- **Reachability of package flaws.** The report says "reachability unknown", since the call path into the package isn't followed.
- **Reflection, generated code, and calls through unknown packages.**

## Wrong alarms

"Strong evidence" findings were right in 85 to 88% of the cases in Python and 52 to 58% in JavaScript, see [RESULTS](RESULTS.md). Findings under "possible" need a look by a person: about half of them are wrong.

## Missed flaws

On test applications it finds about a quarter to a third of the labelled flaws in Python and a quarter in JavaScript. **Most flaws in a real application are not found by this tool**, or by any other static scanner that was compared. Use it next to a review by a person and tests with two accounts.

## Files that are left out

Tests, samples and copied libraries are checked for secrets and malware signs only. The summary says how many code files that were, and section 3 names the folders. `node_modules`, virtual environments and caches are not read at all, and are listed.
