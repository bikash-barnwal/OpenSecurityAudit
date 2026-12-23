# Security model

The audited code is treated as an attacker. The person who runs the tool is trusted.

## Walls around the analysis (Linux)

| Layer | What it stops |
|---|---|
| Own user, mount, network and message spaces | There is no network device inside |
| Read-only mount of the target | Any write to your code |
| Landlock | Reading anything but the target, the program and the flaw lists |
| seccomp | All sockets, also local ones such as Docker's, tracing, new namespaces, kernel modules, new mounts |
| No capabilities, no new privileges, limits on memory, time, processes and file size | Escalation and endless work |
| Clean environment | Your tokens and cloud keys aren't passed on |

**It proves itself.** Before the target is read, the process tries to connect out, reach a local socket, write to the target and read a file in your home folder. If the network or the target isn't blocked, the scan stops with code 3.

## Other defences

- Git hooks and settings never run, because the `git` program is never started on a target.
- Scanners get a copy with made-up names, without the project's own scanner settings, and with "ignore this" comments switched off. All such comments are listed in the report.
- A scanner is used only when its files match the digest in `engines.lock.json`.
- Archives are listed and not opened.
- Files that can't be read in full, steps that run out of time and broken package files are named in the coverage. A file can't hide by being huge, having odd bytes or very long lines.
- Text from the project is escaped in Markdown, and control characters are removed.

## How permission for live tests is checked

Nothing is sent without a scope file that lies outside the project. It needs:

- who allowed it, a reference, and a period of 31 days at most
- exact origins and every approved address
- the exact pages, with methods GET, HEAD and OPTIONS only

The tool can't check that the named person really agreed. That stays your responsibility. It does refuse metadata and link-local addresses always, private ones without an extra flag, two-account tests on production, names that point elsewhere, redirects, and more requests than the limit. A file named `STOP` in the auditor's data folder ends a running test. Every decision is in `evidence/runtime-requests.json`.

## Limits

- `npx` runs before this tool does, and it obeys the folder it is started in: a project can ship its own `node_modules/.bin/opensecurityaudit`, or a download address in `.npmrc`. For code that you don't trust, start `npx` in your home folder and give the path of the project.
- Up to version 1.2.1, the npm package started Python in the project folder while it installed the scanner. It also took programs such as `test` from the `node_modules/.bin` of the project, and on Windows a `wsl.exe` in the project folder. A hostile project could run code that way. Later versions don't look in the project.
- A flaw in the Linux kernel could break the sandbox. For code that you believe is hostile, use a throwaway machine as well.
- The sandbox has no process space of its own. The names and start commands of your running programs can be read inside it. Their environment settings can't, that was tested.
- macOS uses `sandbox-exec`, which blocks the network and writes but not reading your home folder. It was never run there.
- Windows works only through WSL 2. All tests pass there on Ubuntu, but other distributions weren't tried.
- `--allow-weak-sandbox` removes the promise.
- Reports hold file names, code lines and weaknesses. Treat them as confidential.
- The data folder (`~/.local/share/opensecurityaudit`) holds earlier results and the key for secret fingerprints.
