import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.config import _parse_subset, load_allowlist
from dockwall.models import Facts
from dockwall.report import render_json, render_table
from dockwall.rules import evaluate

ROOT = os.path.join(os.path.dirname(__file__), "..")
FAKEBIN = os.path.join(os.path.dirname(__file__), "fixtures", "fakebin")


def setUpModule():
    # Snapshot/zip checkouts can drop the executable bit on the fake
    # docker/ufw/ss scripts; restore it so PATH lookups find them.
    for name in os.listdir(FAKEBIN):
        path = os.path.join(FAKEBIN, name)
        os.chmod(path, os.stat(path).st_mode | 0o111)


class TestAllowlistParsing(unittest.TestCase):
    def test_subset_parser(self):
        data = _parse_subset(
            '[[allow]]\nport = "443/tcp"\nreason = "public site"\n'
            'expires = "2027-01-01"\n\n[[allow]]\ncontainer = "db"\n'
            "expires = '2027-02-01'\n")
        self.assertEqual(len(data["allow"]), 2)
        self.assertEqual(data["allow"][0]["port"], "443/tcp")

    def test_load_file_and_missing(self):
        entries, error = load_allowlist("/nonexistent/.dockwall.toml")
        self.assertEqual((entries, error), ([], None))
        with tempfile.NamedTemporaryFile("w", suffix=".toml",
                                         delete=False) as handle:
            handle.write('[[allow]]\nport = "5432/tcp"\n'
                         'reason = "test"\nexpires = "2027-01-01"\n')
            path = handle.name
        try:
            entries, error = load_allowlist(path)
            self.assertIsNone(error)
            self.assertEqual(len(entries), 1)
            self.assertFalse(entries[0].is_expired(datetime.date(2026, 12, 28)))
        finally:
            os.unlink(path)


class TestReport(unittest.TestCase):
    def _facts(self):
        from dockwall.models import ContainerFact, PortBinding
        db = ContainerFact(
            name="db", image="postgres:16", running=True,
            bindings=[PortBinding(host_ip="0.0.0.0", host_port="5432",
                                  container_port=5432, protocol="tcp")])
        return Facts(containers=[db], docker_available=True,
                     engine_version="29.9.3",
                     ufw={"active": True, "default_in": "deny", "rules": []},
                     skipped=[{"check": "iptables", "reason": "needs sudo"}])

    def test_json_schema(self):
        facts = self._facts()
        payload = json.loads(render_json(evaluate(facts), facts))
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["tool"], "dockwall")
        self.assertIn(payload["grade"], "ABCDF")
        self.assertTrue(payload["findings"])
        self.assertEqual(payload["skipped_checks"][0]["check"], "iptables")
        for finding in payload["findings"]:
            for key in ("rule_id", "severity", "title", "container",
                        "bind", "ufw_intent", "reality", "fix_hint"):
                self.assertIn(key, finding)

    def test_table_has_disclaimer_and_skipped(self):
        facts = self._facts()
        table = render_table(evaluate(facts), facts, color=False)
        self.assertIn("CRITICAL", table)
        self.assertIn("cloud/provider firewall", table)
        self.assertIn("Skipped checks", table)
        self.assertIn("dockwall fix", table)


def run_cli(args, env_extra=None, cwd=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    env["NO_COLOR"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run([sys.executable, "-m", "dockwall"] + args,
                          capture_output=True, text=True, env=env, cwd=cwd,
                          timeout=60)


class TestCli(unittest.TestCase):
    def test_version(self):
        proc = run_cli(["--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("dockwall 0.3.0", proc.stdout)

    def test_explain(self):
        proc = run_cli(["explain", "DW-003"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("UFW says DENY", proc.stdout)
        proc = run_cli(["explain", "DW-999"])
        self.assertEqual(proc.returncode, 2)

    def test_fake_host_critical_exit_1(self):
        env = {"PATH": FAKEBIN + os.pathsep + os.environ["PATH"]}
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(["scan", "--no-color"], env_extra=env, cwd=tmp)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("CRITICAL", proc.stdout)
        self.assertIn("OPEN despite UFW DENY", proc.stdout)
        self.assertIn("127.0.0.1:3000", proc.stdout)
        self.assertIn("grade", proc.stdout)
        # secret value from fake inspect must never appear
        self.assertNotIn("POSTGRES_PASSWORD=postgres", proc.stdout)

    def test_fake_host_json(self):
        env = {"PATH": FAKEBIN + os.pathsep + os.environ["PATH"]}
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(["scan", "--json"], env_extra=env, cwd=tmp)
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        crit = [f for f in payload["findings"] if f["severity"] == "CRITICAL"]
        self.assertGreaterEqual(len(crit), 2)
        self.assertTrue(any("DW-003" in f["also"] for f in crit))
        self.assertTrue(any("DW-013" in f["also"] for f in crit))

    def test_no_docker_exit_2_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, "emptybin")
            os.mkdir(empty)
            proc = run_cli(["scan", "--no-color"],
                           env_extra={"PATH": empty}, cwd=tmp)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Skipped checks", proc.stdout)
        self.assertIn("cannot verify", proc.stderr)


if __name__ == "__main__":
    unittest.main()
