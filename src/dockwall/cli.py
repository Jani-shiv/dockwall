"""DockWall CLI.

Exit codes: 0 clean · 1 risky findings · 2 error / cannot verify.
"""
import argparse
import os
import sys

from . import __version__
from .collectors import collect_all
from .compose import ComposeError, check_services, parse_compose_file
from .config import load_allowlist
from .explain import EXPLANATIONS
from .fix import (FixOptions, apply_file_fix, discover_compose_files,
                  docker_run_hints, plan_file_fix)
from .report import render_json, render_table
from .rules import evaluate
from .sarif import render_sarif
from .watch import default_state_path, run_watch


def _add_output_args(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--json", action="store_true", help="JSON output")
    group.add_argument("--sarif", action="store_true",
                       help="SARIF 2.1.0 output (GitHub code scanning)")
    parser.add_argument("--quiet", action="store_true",
                        help="only CRITICAL/HIGH rows plus summary")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colour (NO_COLOR env also honoured)")
    parser.add_argument("--allowlist", metavar="PATH", default=None,
                        help="allowlist file (default: .dockwall.toml "
                             "if present)")
    parser.add_argument("--config", metavar="PATH", default=None,
                        help="alias for --allowlist")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dockwall",
        description="What UFW says vs what Docker actually published. "
                    "Scan and check are read-only; fix is a dry-run "
                    "diff unless --apply is passed.")
    parser.add_argument("--version", action="version",
                        version="dockwall %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan this host (default)")
    _add_output_args(scan)

    check = sub.add_parser(
        "check", help="static preflight of compose files (no daemon)")
    check.add_argument("files", nargs="+", metavar="COMPOSE_FILE")
    _add_output_args(check)

    fix = sub.add_parser(
        "fix", help="dry-run diff binding sensitive compose ports "
                    "to 127.0.0.1")
    fix.add_argument("files", nargs="*", metavar="COMPOSE_FILE",
                     help="default: compose.yaml / docker-compose.yml "
                          "in the current directory")
    fix.add_argument("--apply", action="store_true",
                     help="write the changes (timestamped backup first)")
    fix.add_argument("--yes", action="store_true",
                     help="skip the confirmation prompt with --apply")
    fix.add_argument("--all", action="store_true", dest="include_all",
                     help="also bind non-sensitive non-web ports")
    fix.add_argument("--include-web", action="store_true",
                     help="also bind public web ports 80/443")
    fix.add_argument("--include-ssh", action="store_true",
                     help="also bind SSH port 22 (careful: lockout risk)")
    fix.add_argument("--scan", action="store_true",
                     help="also print corrected docker run hints for "
                          "running non-Compose containers")
    fix.add_argument("--allowlist", metavar="PATH", default=None)
    fix.add_argument("--config", metavar="PATH", default=None,
                     help="alias for --allowlist")

    watch = sub.add_parser(
        "watch", help="alert only on NEW critical/high exposure")
    watch.add_argument("--interval", type=int, default=300,
                       metavar="SECONDS",
                       help="seconds between checks (default 300)")
    watch.add_argument("--webhook", metavar="URL", default=None,
                       help="POST new findings as JSON to this URL")
    watch.add_argument("--once", action="store_true",
                       help="one check and exit (cron-friendly)")
    watch.add_argument("--state", metavar="PATH", default=None,
                       help="state file (default: %s)"
                            % default_state_path())
    watch.add_argument("--allowlist", metavar="PATH", default=None)
    watch.add_argument("--config", metavar="PATH", default=None,
                       help="alias for --allowlist")

    explain = sub.add_parser("explain", help="explain a rule, e.g. DW-003")
    explain.add_argument("rule_id")
    return parser


def _use_color(args):
    if getattr(args, "no_color", False):
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    return sys.stdout.isatty()


def _load_allowlist_or_error(args):
    path = getattr(args, "allowlist", None) or \
        getattr(args, "config", None) or ".dockwall.toml"
    entries, error = load_allowlist(path)
    if error:
        print("dockwall: %s" % error, file=sys.stderr)
    return entries, error


def _risky(findings):
    return [f for f in findings
            if not f.suppressed and f.severity in ("CRITICAL", "HIGH")]


def run_scan(args):
    entries, error = _load_allowlist_or_error(args)
    if error:
        return 2
    facts = collect_all()
    findings = evaluate(facts, entries)
    if args.sarif:
        sys.stdout.write(render_sarif(findings))
    elif args.json:
        sys.stdout.write(render_json(findings, facts))
    else:
        sys.stdout.write(render_table(findings, facts,
                                      color=_use_color(args),
                                      quiet=args.quiet))
    if not facts.docker_available:
        print("dockwall: cannot verify Docker exposure — %s"
              % (facts.docker_error or "docker unavailable"),
              file=sys.stderr)
        return 2
    return 1 if _risky(findings) else 0


def run_check(args):
    entries, error = _load_allowlist_or_error(args)
    if error:
        return 2
    services = []
    warnings = []
    had_error = False
    for path in args.files:
        try:
            file_services, file_warnings = parse_compose_file(path)
        except (OSError, ComposeError) as exc:
            print("dockwall check: %s" % exc, file=sys.stderr)
            had_error = True
            continue
        services.extend(file_services)
        warnings.extend(file_warnings)
    if not services and had_error:
        return 2
    findings, facts = check_services(services, entries)
    facts.skipped = [{"check": "compose parse", "reason": w}
                     for w in warnings]
    if args.sarif:
        sys.stdout.write(render_sarif(findings))
    elif args.json:
        sys.stdout.write(render_json(findings, facts, mode="check"))
    else:
        sys.stdout.write(render_table(
            findings, facts, color=_use_color(args), quiet=args.quiet,
            heading="DockWall check (%s)" % ", ".join(args.files)))
    for warning in warnings:
        print("dockwall check: %s" % warning, file=sys.stderr)
    if had_error:
        return 2
    return 1 if _risky(findings) else 0


def run_fix(args, input_fn=input):
    entries, error = _load_allowlist_or_error(args)
    if error:
        return 2
    files = list(args.files) or discover_compose_files()
    if not files:
        print("dockwall fix: no compose file found here "
              "(looked for compose.yaml, compose.yml, "
              "docker-compose.yaml, docker-compose.yml); "
              "pass one explicitly", file=sys.stderr)
        return 2
    options = FixOptions(include_all=args.include_all,
                         include_web=args.include_web,
                         include_ssh=args.include_ssh)
    results = []
    had_error = False
    for path in files:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            print("dockwall fix: %s" % exc, file=sys.stderr)
            had_error = True
            continue
        result = plan_file_fix(path, text, options, entries)
        if result.error:
            print("dockwall fix: %s" % result.error, file=sys.stderr)
            had_error = True
        results.append(result)
    if had_error:
        return 2

    total_changes = sum(len(r.changes) for r in results)
    for result in results:
        if result.diff:
            sys.stdout.write(result.diff)
            if not result.diff.endswith("\n"):
                sys.stdout.write("\n")
        for service, spec, reason in result.skips:
            where = "%s %s" % (service, spec) if service else spec
            print("  left alone: %s — %s" % (where, reason))
    if args.scan:
        facts = collect_all()
        if not facts.docker_available:
            print("dockwall fix: cannot inspect running containers — %s"
                  % (facts.docker_error or "docker unavailable"),
                  file=sys.stderr)
        else:
            hints = docker_run_hints(facts.containers)
            if hints:
                print("\nRunning non-Compose containers:")
                for hint in hints:
                    print("  %s" % hint)
    if not total_changes:
        print("Nothing to fix: no sensitive service is published on a "
              "wildcard bind in %s." % ", ".join(files))
        return 0
    if not args.apply:
        print("\nDry run: %d change(s) in %d file(s). Nothing written. "
              "Re-run with --apply to write (a timestamped backup is "
              "made first), then `docker compose up -d` to recreate "
              "the containers."
              % (total_changes,
                 sum(1 for r in results if r.changes)))
        return 1
    if not args.yes:
        try:
            answer = input_fn(
                "Apply %d change(s)? A timestamped backup will be "
                "written first. [y/N] " % total_changes)
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted; nothing written.")
            return 1
    for result in results:
        if result.changes:
            backup = apply_file_fix(result)
            print("Wrote %s (backup: %s)" % (result.path, backup))
    print("Now recreate the containers: docker compose up -d. "
          "If a service was reachable from the internet, also rotate "
          "its password and check its logs.")
    return 0


def run_watch_command(args):
    entries, error = _load_allowlist_or_error(args)
    if error:
        return 2
    if args.interval < 1:
        print("dockwall watch: --interval must be at least 1 second",
              file=sys.stderr)
        return 2

    def scan_fn():
        facts = collect_all()
        return evaluate(facts, entries), facts

    return run_watch(scan_fn, args.state or default_state_path(),
                     webhook_url=args.webhook, interval=args.interval,
                     once=args.once)


def run_explain(rule_id):
    key = rule_id.strip().upper()
    if key not in EXPLANATIONS:
        print("dockwall: unknown rule %s (try DW-001..DW-014)" % rule_id,
              file=sys.stderr)
        return 2
    title, body = EXPLANATIONS[key]
    print("%s — %s\n\n%s" % (key, title, body))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-") and \
            argv[0] not in ("--version", "-h", "--help"):
        argv = ["scan"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "explain":
        return run_explain(args.rule_id)
    if args.command == "check":
        return run_check(args)
    if args.command == "fix":
        return run_fix(args)
    if args.command == "watch":
        return run_watch_command(args)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
