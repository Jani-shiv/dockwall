import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.cli import build_parser, run_guard
from dockwall.completions import COMMANDS, render_completions
from dockwall.config import AllowEntry
from dockwall.guard import (GuardError, GuardTarget, apply_commands,
                            parse_allow_sources, parse_port_spec,
                            plan_guard, targets_from_findings,
                            targets_from_ports, undo_commands)
from dockwall.html_report import render_html
from dockwall.models import Facts, Finding

ROOT = os.path.join(os.path.dirname(__file__), "..")
FUTURE = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()


def finding(**kw):
    base = dict(rule_id="DW-001", severity="CRITICAL", title="Postgres",
                container="db", bind="0.0.0.0:5432/tcp",
                host_port="5432", protocol="tcp",
                reality="OPEN despite UFW DENY")
    base.update(kw)
    return Finding(**base)


class FakeRunner:
    """Records argv lists; scripted results by call index or matcher."""

    def __init__(self, existing=None, fail_on=None):
        self.calls = []
        self.existing = existing or {}
        self.fail_on = fail_on  # substring of joined argv -> fail

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[1:2] == ["-S"]:
            family = 6 if argv[0] == "ip6tables" else 4
            lines = self.existing.get(family)
            if lines is None:
                return 1, "", "iptables: No chain/target/match by that name."
            return 0, "-N DOCKER-USER\n" + "\n".join(lines) + "\n", ""
        if self.fail_on and self.fail_on in " ".join(argv):
            return 1, "", "simulated failure"
        return 0, "", ""


class TestGuardPlanning(unittest.TestCase):
    def test_allow_then_drop_order_and_tagging(self):
        targets = [GuardTarget(5432, "tcp", False, "db")]
        sources = parse_allow_sources(["203.0.113.7", "198.51.100.0/24"])
        commands, notes = plan_guard(targets, sources)
        self.assertEqual(len(commands), 3)
        self.assertEqual([c[-1] for c in commands],
                         ["ACCEPT", "ACCEPT", "DROP"])
        self.assertEqual([c[3] for c in commands], ["1", "2", "3"])
        for argv in commands:
            self.assertIn("dockwall-guard", argv)
            self.assertIn("--ctorigdstport", argv)
            self.assertIn("5432", argv)
        self.assertIn("203.0.113.7/32", commands[0])
        self.assertNotIn("-s", commands[2])

    def test_invalid_allow_and_port(self):
        with self.assertRaises(GuardError):
            parse_allow_sources(["not-an-ip"])
        with self.assertRaises(GuardError):
            parse_allow_sources(["999.1.1.1"])
        with self.assertRaises(GuardError):
            parse_port_spec("0")
        with self.assertRaises(GuardError):
            parse_port_spec("70000")
        with self.assertRaises(GuardError):
            parse_port_spec("53/sctp")
        self.assertEqual(parse_port_spec("5353/udp"), (5353, "udp"))

    def test_ssh_web_and_allowlist_skips(self):
        findings = [
            finding(host_port="22", bind="0.0.0.0:22/tcp", container="ssh"),
            finding(host_port="443", bind="0.0.0.0:443/tcp",
                    container="caddy", severity="OK"),
            finding(suppressed=True, suppress_reason="known, expires soon"),
        ]
        targets, skips = targets_from_findings(findings)
        self.assertEqual(targets, [])
        reasons = " ".join(r for _d, r in skips)
        self.assertIn("SSH", reasons)
        self.assertIn("allowlisted", reasons)
        # explicit --port: same protections, allowlist entry honoured
        entry = AllowEntry({"port": "6379/tcp", "reason": "internal",
                            "expires": FUTURE})
        targets, skips = targets_from_ports(
            ["22", "443", "6379", "5432"], [entry])
        self.assertEqual([(t.port, t.ipv6) for t in targets],
                         [(5432, False)])
        self.assertEqual(len(skips), 3)
        targets, _ = targets_from_ports(
            ["22", "443"], [], include_ssh=True, include_web=True)
        self.assertEqual(len(targets), 2)

    def test_ipv6_mirror_and_no_source_note(self):
        findings = [finding(),
                    finding(bind="[::]:5432/tcp")]
        targets, _ = targets_from_findings(findings)
        self.assertEqual([(t.port, t.ipv6) for t in targets],
                         [(5432, False), (5432, True)])
        sources = parse_allow_sources(["203.0.113.7"])
        commands, notes = plan_guard(targets, sources)
        binaries = [c[0] for c in commands]
        self.assertIn("ip6tables", binaries)
        v6 = [c for c in commands if c[0] == "ip6tables"]
        self.assertEqual([c[-1] for c in v6], ["DROP"])
        self.assertTrue(any("no IPv6" in n for n in notes))
        # with a v6 source, ACCEPT appears in ip6tables too
        sources = parse_allow_sources(["203.0.113.7", "2001:db8::1"])
        commands, _ = plan_guard(targets, sources)
        v6 = [c for c in commands if c[0] == "ip6tables"]
        self.assertEqual([c[-1] for c in v6], ["ACCEPT", "DROP"])
        self.assertIn("2001:db8::1/128", v6[0])

    def test_idempotent_skip_existing(self):
        existing = {4: [
            '-A DOCKER-USER -p tcp -s 203.0.113.7/32 -m conntrack '
            '--ctorigdstport 5432 --ctdir ORIGINAL -m comment '
            '--comment "dockwall-guard" -j ACCEPT',
            '-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 '
            '--ctdir ORIGINAL -m comment --comment "dockwall-guard" '
            '-j DROP',
            '-A DOCKER-USER -j RETURN',
        ]}
        commands, notes = plan_guard(
            [GuardTarget(5432)], parse_allow_sources(["203.0.113.7"]),
            existing)
        self.assertEqual(commands, [])
        self.assertEqual(len(notes), 2)

    def test_undo_generation_only_tagged(self):
        existing = {4: [
            '-A DOCKER-USER -p tcp -s 203.0.113.7/32 -m conntrack '
            '--ctorigdstport 5432 -m comment --comment "dockwall-guard" '
            '-j ACCEPT',
            '-A DOCKER-USER -j RETURN',
            '-A DOCKER-USER -p tcp --dport 22 -j ACCEPT',
        ], 6: [
            '-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 '
            '-m comment --comment "dockwall-guard" -j DROP',
        ]}
        commands = undo_commands(existing)
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0][:3], ["iptables", "-D", "DOCKER-USER"])
        self.assertEqual(commands[1][0], "ip6tables")
        for argv in commands:
            self.assertIn("dockwall-guard", argv)


class TestGuardApply(unittest.TestCase):
    def _args(self, extra):
        return build_parser().parse_args(["guard"] + extra)

    def test_apply_snapshot_and_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "guard-snapshot.json")
            runner = FakeRunner(existing={4: ["-A DOCKER-USER -j RETURN"],
                                          6: ["-A DOCKER-USER -j RETURN"]})
            args = self._args(["--allow", "203.0.113.7", "--port", "5432",
                               "--apply", "--yes", "--state", state])
            rc = run_guard(args, runner=runner, euid_fn=lambda: 0)
            self.assertEqual(rc, 0)
            inserts = [c for c in runner.calls if c[1] == "-I"]
            self.assertEqual(len(inserts), 2)
            with open(state) as handle:
                snapshot = json.load(handle)
            self.assertEqual(snapshot["docker_user_rules"],
                             ["-A DOCKER-USER -j RETURN"])
            self.assertEqual(len(snapshot["commands"]), 2)

    def test_apply_requires_root_and_confirm(self):
        runner = FakeRunner(existing={4: [], 6: []})
        args = self._args(["--allow", "203.0.113.7", "--port", "5432",
                           "--apply", "--yes"])
        self.assertEqual(run_guard(args, runner=runner,
                                   euid_fn=lambda: 1000), 2)
        self.assertEqual([c for c in runner.calls if c[1] == "-I"], [])
        args = self._args(["--allow", "203.0.113.7", "--port", "5432",
                           "--apply"])
        rc = run_guard(args, input_fn=lambda _p: "n", runner=runner,
                       euid_fn=lambda: 0)
        self.assertEqual(rc, 1)
        self.assertEqual([c for c in runner.calls if c[1] == "-I"], [])

    def test_apply_refuses_missing_chain(self):
        runner = FakeRunner(existing={})  # no chain either family
        args = self._args(["--allow", "203.0.113.7", "--port", "5432",
                           "--apply", "--yes"])
        self.assertEqual(run_guard(args, runner=runner,
                                   euid_fn=lambda: 0), 2)
        self.assertEqual([c for c in runner.calls if c[1] == "-I"], [])

    def test_rollback_on_partial_failure(self):
        commands, _ = plan_guard(
            [GuardTarget(5432), GuardTarget(6379)],
            parse_allow_sources(["203.0.113.7"]))
        runner = FakeRunner(fail_on="6379")
        ok, message = apply_commands(commands, runner)
        self.assertFalse(ok)
        self.assertIn("rolled back", message)
        deletes = [c for c in runner.calls if c[1] == "-D"]
        # first port's ACCEPT+DROP were applied, then deleted in reverse
        self.assertEqual(len(deletes), 2)
        self.assertEqual(deletes[0][-1], "DROP")
        self.assertEqual(deletes[1][-1], "ACCEPT")

    def test_undo_dry_run_and_apply(self):
        existing = {4: [
            '-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 '
            '-m comment --comment "dockwall-guard" -j DROP',
        ], 6: []}
        runner = FakeRunner(existing=existing)
        args = self._args(["--undo"])
        self.assertEqual(run_guard(args, runner=runner,
                                   euid_fn=lambda: 0), 1)
        self.assertEqual([c for c in runner.calls if c[1] == "-D"], [])
        with tempfile.TemporaryDirectory() as tmp:
            args = self._args(["--undo", "--apply", "--yes", "--state",
                               os.path.join(tmp, "snap.json")])
            self.assertEqual(run_guard(args, runner=runner,
                                       euid_fn=lambda: 0), 0)
        self.assertEqual(len([c for c in runner.calls if c[1] == "-D"]), 1)

    def test_missing_allow_is_error(self):
        args = self._args(["--port", "5432"])
        self.assertEqual(run_guard(args, runner=FakeRunner(),
                                   euid_fn=lambda: 0), 2)


class TestHtmlReport(unittest.TestCase):
    def test_structure_and_escaping(self):
        evil = finding(container="<script>alert(1)</script>",
                       title='Postgres "open" & exposed',
                       why="a < b & c > d", fix_hint='bind "127.0.0.1"')
        facts = Facts(docker_available=True)
        page = render_html([evil], facts)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn("THE DOCKWALL GAZETTE", page)
        self.assertIn('class="grade D"', page)
        self.assertIn("1 critical", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("&quot;open&quot; &amp; exposed", page)
        self.assertIn("Why:", page)
        self.assertIn("Fix:", page)
        # self-contained: no external references
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)
        self.assertNotIn("<link", page)
        self.assertNotIn("src=", page)


class TestCompletions(unittest.TestCase):
    def test_every_subcommand_in_each_shell(self):
        for shell in ("bash", "zsh", "fish"):
            script = render_completions(shell)
            for name in COMMANDS:
                self.assertIn(name, script, "%s missing %s" % (shell, name))
            for name, flags in COMMANDS.items():
                for flag in flags:
                    self.assertIn(flag.lstrip("-"), script,
                                  "%s missing %s %s" % (shell, name, flag))

    def test_unknown_shell(self):
        with self.assertRaises(ValueError):
            render_completions("powershell")


class TestCliV03(unittest.TestCase):
    def run_cli(self, args, cwd):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.join(ROOT, "src")
        return subprocess.run(
            [sys.executable, "-m", "dockwall"] + args,
            capture_output=True, text=True, cwd=cwd, env=env, timeout=30)

    def test_version_and_completions_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(["--version"], tmp)
            self.assertIn("dockwall 0.3.0", proc.stdout)
            proc = self.run_cli(["completions", "zsh"], tmp)
            self.assertEqual(proc.returncode, 0)
            self.assertIn("#compdef dockwall", proc.stdout)
            self.assertIn("guard", proc.stdout)

    def test_guard_dry_run_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                ["guard", "--allow", "203.0.113.7", "--port", "5432"], tmp)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("iptables -I DOCKER-USER", proc.stdout)
            self.assertIn("dockwall-guard", proc.stdout)
            self.assertIn("Dry run", proc.stdout)
            proc = self.run_cli(
                ["guard", "--allow", "bogus", "--port", "5432"], tmp)
            self.assertEqual(proc.returncode, 2)

    def test_check_html_cli_exit_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            compose = os.path.join(tmp, "docker-compose.yml")
            with open(compose, "w") as handle:
                handle.write('services:\n  db:\n    image: postgres:16\n'
                             '    ports:\n      - "5432:5432"\n')
            proc = self.run_cli(
                ["check", "docker-compose.yml", "--html", "report.html"],
                tmp)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("HTML report written to report.html", proc.stdout)
            with open(os.path.join(tmp, "report.html")) as handle:
                page = handle.read()
            self.assertIn("grade", page)
            self.assertIn("5432", page)


if __name__ == "__main__":
    unittest.main()
