"""DockWall CLI.

Exit codes: 0 clean · 1 risky findings · 2 error / cannot verify.
"""
import argparse
import os
import sys

from . import __version__
from .collectors import collect_all
from .config import load_allowlist
from .explain import EXPLANATIONS
from .report import render_json, render_table
from .rules import evaluate


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dockwall",
        description="What UFW says vs what Docker actually published. "
                    "Read-only scan; nothing is changed.")
    parser.add_argument("--version", action="version",
                        version="dockwall %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan this host (default)")
    scan.add_argument("--json", action="store_true", help="JSON output")
    scan.add_argument("--quiet", action="store_true",
                      help="only CRITICAL/HIGH rows plus summary")
    scan.add_argument("--no-color", action="store_true",
                      help="disable colour (NO_COLOR env also honoured)")
    scan.add_argument("--allowlist", metavar="PATH", default=None,
                      help="allowlist file (default: .dockwall.toml if present)")
    scan.add_argument("--config", metavar="PATH", default=None,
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


def run_scan(args):
    allowlist_path = args.allowlist or args.config or ".dockwall.toml"
    entries, error = load_allowlist(allowlist_path)
    if error:
        print("dockwall: %s" % error, file=sys.stderr)
        return 2
    facts = collect_all()
    findings = evaluate(facts, entries)
    if args.json:
        sys.stdout.write(render_json(findings, facts))
    else:
        sys.stdout.write(render_table(findings, facts,
                                      color=_use_color(args),
                                      quiet=args.quiet))
    if not facts.docker_available:
        print("dockwall: cannot verify Docker exposure — %s"
              % (facts.docker_error or "docker unavailable"), file=sys.stderr)
        return 2
    risky = [f for f in findings
             if not f.suppressed and f.severity in ("CRITICAL", "HIGH")]
    return 1 if risky else 0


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
    if not argv or argv[0].startswith("-") and argv[0] not in ("--version", "-h", "--help"):
        argv = ["scan"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "explain":
        return run_explain(args.rule_id)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
