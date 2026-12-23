"""The command line."""

from __future__ import annotations

import json
import signal
import sys
from collections import Counter
from pathlib import Path

import click

from . import __version__, audit, settings
from .core.models import CoverageStatus, Domain, ScanResult, Severity, Validation
from .core.text import line

OK, FOUND, INCOMPLETE, BAD_SETUP, INTERNAL = 0, 1, 2, 3, 4
STRONG = (Validation.STRONG, Validation.RUNTIME, Validation.FIXTURE)
COLORS = {Severity.CRITICAL: "red", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "cyan", Severity.INFO: "white"}


class Group(click.Group):
    """Gives wrong usage its own exit code, so that CI can tell it from findings."""

    def main(self, *args, **kwargs):
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so that temporary files are removed
        try:
            code = super().main(*args, **{**kwargs, "standalone_mode": False})
            sys.exit(code if isinstance(code, int) else OK)
        except click.exceptions.Abort:
            sys.exit(130)
        except click.ClickException as exc:
            exc.show()
            sys.exit(BAD_SETUP)


def fail(message: str, code: int) -> None:
    click.secho(line(message, 1200), fg="red", err=True)
    raise SystemExit(code)


@click.group(cls=Group, context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 110})
def main() -> None:
    """Audits the security of a codebase. It reads and reports. It never changes the code and never runs it.

    Exit codes: 0 done, 1 findings at or above --fail-on, 2 the audit is incomplete, 3 wrong usage, scope or settings, 4 internal error.
    """


@main.command()
def version() -> None:
    """Shows the version of the auditor and its rules."""
    from .core.registry import RULES, ruleset_version

    click.echo(f"OpenSecurityAudit {__version__}, {len(RULES)} rules ({ruleset_version()})")


@main.command()
def doctor() -> None:
    """Checks whether this machine can run an audit safely."""
    from .sandbox import launch

    good = True
    click.echo(f"Python {sys.version.split()[0]} on {sys.platform}")
    try:
        state = launch.probe(Path(__file__).resolve().parent)
        good = state["level"] == "enforced"
        click.secho(f"Sandbox: {state['level']}", fg="green" if good else "red")
        for name, what in state["layers"].items():
            click.echo(f"  on       {name}{f' ({what})' if isinstance(what, str) and what != 'on' else ''}")
        for name, why in state["missing"].items():
            click.echo(f"  missing  {name}: {line(why)}")
        proof = state["proof"]
        click.echo(f"  tested   network blocked: {_word(proof['network_blocked'])}, target read-only: {_word(proof['target_read_only'])}, home folder hidden: {_word(proof['secrets_hidden'])}")
    except (launch.SandboxError, OSError) as exc:
        good = False
        click.secho(f"Sandbox: failed ({line(str(exc))})", fg="red")
    _show_database()
    _show_tools()
    if not good:
        click.echo("\nA scan will refuse to run here. Use Linux with user namespaces or Landlock, WSL 2, or macOS. On Ubuntu 24.04 and newer, AppArmor may block user namespaces.")
        raise SystemExit(BAD_SETUP)
    click.secho("\nReady.", fg="green")


def _word(value: bool) -> str:
    return "yes" if value else "NO"


def _show_database() -> None:
    rows: list = []
    _, info = audit._database(rows)
    if not info["available"]:
        click.secho(f"Advisories: {info['note']}. Run `opensecurityaudit db-update`.", fg="yellow")
        return
    text = f"Advisories: {info['advisories']} flaws, {info['malicious_packages']} hostile packages, {info['exploited']} exploited flaws, {info['age_days']} days old"
    click.secho(text + (" (stale, run db-update)" if info["stale"] else ""), fg="yellow" if info["stale"] else None)


def _show_tools() -> None:
    from .adapters import catalog, pins

    for name in catalog.ADAPTERS:
        state, why, _ = pins.check(name, catalog.BY_NAME[name].binary, settings.lock_file())
        click.echo(f"Optional scanner {name}: {state}, {why}")


@main.command()
@click.option("--pin", "to_pin", metavar="NAME", help="Trust the installed copy of this scanner from now on.")
def tools(to_pin: str | None) -> None:
    """Lists every scanner named in the plan and its true state here."""
    from .adapters import catalog, pins

    if to_pin:
        if to_pin not in catalog.ADAPTERS:
            fail(f"There is no adapter for {to_pin}. Known: {', '.join(catalog.ADAPTERS)}.", BAD_SETUP)
        try:
            pin = pins.pin(to_pin, catalog.BY_NAME[to_pin].binary, settings.lock_file())
        except LookupError as exc:
            fail(str(exc), BAD_SETUP)
        click.echo(f"{to_pin} {pin.version} is pinned to {pin.digest[:16]}… in {settings.lock_file()}")
        return
    for tool in catalog.TOOLS:
        state = tool.state
        if tool.name in catalog.ADAPTERS:
            state = f"{tool.state}, {pins.check(tool.name, tool.binary, settings.lock_file())[0]}"
        click.echo(f"{tool.name:26} {state:22} {tool.purpose} ({tool.licence}). {tool.note}".rstrip())


@main.command("db-update")
@click.option("--advisories", type=click.Path(exists=True, file_okay=False, path_type=Path), help="Folder with OSV files, instead of the download.")
@click.option("--malicious", type=click.Path(exists=True, file_okay=False, path_type=Path), help="Folder with OSV files of hostile packages.")
@click.option("--kev", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="CISA list as JSON.")
@click.option("--epss", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="EPSS scores as CSV or CSV.GZ. Never downloaded by itself.")
def db_update(advisories: Path | None, malicious: Path | None, kev: Path | None, epss: Path | None) -> None:
    """Fetches the public lists of known flaws. This is the only command that uses the internet by itself."""
    from .sca.update import UpdateFailed, update

    if (malicious or kev) and not advisories:
        fail("Give --advisories as well. A copy is always built from all lists at once.", BAD_SETUP)
    try:
        meta = update(settings.ensure_home() / "advisories.db", lambda t: click.echo(t), advisories, malicious, kev, epss)
    except (UpdateFailed, OSError, ValueError) as exc:
        fail(f"The update failed, and the old copy is still in place. {exc}", INCOMPLETE)
    click.secho(f"Done: {meta['advisories']} flaws, {meta['malicious_packages']} hostile packages, {meta['exploited']} exploited flaws.", fg="green")


@main.command()
@click.option("--path", "target", required=True, type=click.Path(path_type=Path), help="Folder to audit.")
@click.option("--output", type=click.Path(path_type=Path), help="Where report folders go. Default: ./reports, or your home folder when ./reports lies inside the target.")
@click.option("--profile", type=click.Choice(audit.PROFILES), default="standard", show_default=True, help="fast: patterns only. deep: more time and the Git history. active-*: also asks a running system, needs --scope.")
@click.option("--category", "categories", multiple=True, type=click.Choice([d.value for d in Domain]), help="Show only this domain. Can be repeated.")
@click.option("--severity", type=click.Choice([s.value for s in Severity]), default="informational", show_default=True, help="Lowest severity to show.")
@click.option("--offline", is_flag=True, help="Kept for clarity. The code audit is always offline.")
@click.option("--include-git-history", "history", is_flag=True, help="Also look for secrets in old commits.")
@click.option("--dispositions", type=click.Path(path_type=Path), help="Your own file with decisions about earlier findings.")
@click.option("--scope", type=click.Path(path_type=Path), help="Written permission for the active profiles.")
@click.option("--allow-local-target", "allow_local", is_flag=True, help="Let an active profile ask this machine or a private network.")
@click.option("--allow-weak-sandbox", "allow_weak", is_flag=True, help="Go on when the machine can't enforce the sandbox. Not for code that you don't trust.")
@click.option("--fail-on", type=click.Choice([s.value for s in Severity]), help="Exit with 1 when a finding of this severity or worse is there.")
@click.option("--timeout", "seconds", type=click.IntRange(30, 14_400), default=1200, show_default=True, help="Longest run in seconds.")
def scan(target: Path, output: Path | None, profile: str, categories: tuple[str, ...], severity: str, offline: bool, history: bool, dispositions: Path | None, scope: Path | None, allow_local: bool, allow_weak: bool, fail_on: str | None, seconds: int) -> None:
    """Audits a folder and writes a report."""
    from .report.write import BadReport, write
    from .sandbox.launch import SandboxError
    from .store import Store

    if offline and profile.startswith("active"):
        fail("--offline and an active profile exclude each other.", BAD_SETUP)
    if scope and not profile.startswith("active"):
        fail("--scope only fits the profiles active-safe and active-staging. No request was sent.", BAD_SETUP)
    options = audit.Options(target, output or _output(target), profile, list(categories), Severity(severity), history, allow_weak, dispositions, scope, allow_local, seconds)
    try:
        result, folder = audit.run(options, lambda t: click.secho(f"  {t}", dim=True, err=True))
        with_store = Store(settings.history_file())
        with_store.first_seen(result)
        write(result, folder)
        with_store.save(result, folder)
    except (audit.BadSetup, ValueError) as exc:
        fail(str(exc), BAD_SETUP)
    except SandboxError as exc:
        fail(str(exc), INCOMPLETE if "longer than" in str(exc) else BAD_SETUP if "can't enforce" in str(exc) else INTERNAL)
    except BadReport as exc:
        fail(f"A report file doesn't fit its official schema: {exc}", INTERNAL)
    except Exception as exc:
        fail(f"Internal error, {type(exc).__name__}: {exc}", INTERNAL)
    show(result, folder)
    if fail_on and audit.reached(result, Severity(fail_on)):
        raise SystemExit(FOUND)
    if audit.incomplete(result):
        raise SystemExit(INCOMPLETE)


def _output(target: Path) -> Path:
    here, root = Path.cwd() / "reports", target.expanduser().resolve()
    return Path.home() / "opensecurityaudit-reports" if root == here or root in here.parents else here


def show(result: ScanResult, folder: Path) -> None:
    from .report.markdown import posture

    m, live = result.metadata, [f for f in result.findings if f.validation not in (Validation.FALSE_POSITIVE, Validation.NOT_APPLICABLE)]
    click.echo()
    click.secho(posture(result), bold=True)
    click.echo(f"\n{'':14}strong evidence   possible")
    for level in Severity:
        rows = [f for f in live if f.severity is level]
        strong = sum(f.validation in STRONG for f in rows)
        click.secho(f"{level.value:14}{strong:>15}   {len(rows) - strong:>8}", fg=COLORS[level] if rows else None)
    if live:
        click.echo("\nMost urgent:")
    for f in live[:8]:
        click.echo(f"  {f.id}  {f.severity.value:8} {line(f.title, 60):60}  {line(f'{f.file}:{f.line}', 90)}")
    states = Counter(c.status for c in result.coverage if c.kind == "domain")
    click.echo(f"\nAttack paths: {len(result.paths)}   Packages: {len(result.components)}   Suppressions found and not obeyed: {len(result.suppressions)}")
    click.echo(f"Coverage: {sum(states[s] for s in (CoverageStatus.FINDINGS, CoverageStatus.CLEAN))} of {sum(states.values())} domains checked, see section 4 for the limits")
    if left := result.metadata.options.get("left_out"):
        click.echo(f"Not checked for code flaws: {left} code files that look like tests, samples or copied libraries (section 4)")
    db = m.advisories
    click.echo(f"Advisories: {db['note']}" if not db["available"] else f"Advisories: {db['age_days']} days old{' (stale, run db-update)' if db['stale'] else ''}")
    click.echo(f"Sandbox: {m.sandbox.get('level')}   Folder unchanged: {_word(bool(m.target_unchanged))}   Time: {m.seconds} s")
    for failure in m.failures:
        click.secho(f"Not complete: {line(failure, 300)}", fg="yellow")
    click.echo(f"\nReport: {folder / 'OpenSecurityAudit.md'}")


@main.command()
@click.option("--latest", is_flag=True, help="The newest scan.")
@click.option("--scan-id", help="A scan id, or its first characters.")
@click.option("--format", "kind", type=click.Choice(["summary", "markdown", "json"]), default="summary", show_default=True)
def report(latest: bool, scan_id: str | None, kind: str) -> None:
    """Shows an earlier scan again. Without options it lists the scans."""
    from .report import markdown
    from .store import Store

    store = Store(settings.history_file())
    if not latest and not scan_id:
        rows = store.listing()
        click.echo("\n".join(f"{i}  {when[:19]}  {line(target, 200)}" for i, target, when in rows) or "No scans yet.")
        return
    found = store.get(scan_id) if scan_id else store.latest()
    if found is None:
        fail("There is no such scan, or the id fits several.", BAD_SETUP)
    result, folder = found
    if kind == "summary":
        show(result, folder)
    else:
        click.echo(markdown.render(result) if kind == "markdown" else json.dumps(result.model_dump(mode="json"), indent=2, ensure_ascii=False))


@main.command()
@click.option("--base", required=True, help="Id of the older scan.")
@click.option("--head", required=True, help="Id of the newer scan, or 'latest'.")
@click.option("--output", type=click.Path(path_type=Path), help="Write the comparison to this new file.")
def compare(base: str, head: str, output: Path | None) -> None:
    """Compares two scans."""
    from .compare import compare as diff
    from .compare import markdown
    from .store import Store

    store = Store(settings.history_file())
    pair = [store.latest() if x == "latest" else store.get(x) for x in (base, head)]
    if None in pair:
        fail("One of the scans isn't there. Run `opensecurityaudit report` for a list.", BAD_SETUP)
    text = markdown(diff(pair[0][0], pair[1][0]))
    if output:
        if output.exists():
            fail(f"{output} exists already.", BAD_SETUP)
        output.write_text(text, "utf-8")
    click.echo(text)


@main.command()
@click.option("--suite", type=click.Path(exists=True, file_okay=False, path_type=Path), help="Folder with 'vulnerable' and 'secure' samples that mark expected rules. Default: the samples that ship with the auditor.")
def benchmark(suite: Path | None) -> None:
    """Measures the rules on code with known answers."""
    from .bench import measure, samples

    folder = suite or samples()
    if folder is None:
        fail("The samples aren't installed. Give their folder with --suite.", BAD_SETUP)
    score = measure(folder)
    click.echo(score.text())
    if score.missed or score.false_alarms:
        raise SystemExit(FOUND)


if __name__ == "__main__":
    main()
