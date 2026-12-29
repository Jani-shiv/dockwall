import glob
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

ROOT = os.path.join(os.path.dirname(__file__), "..")
COMPOSE = """\
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
"""


def run_cli(args, cwd, env_extra=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    env.pop("NO_COLOR", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "dockwall"] + args,
        capture_output=True, text=True, cwd=cwd, env=env, timeout=30)


class TestCliV02(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.compose = os.path.join(self.tmp.name, "docker-compose.yml")
        with open(self.compose, "w", encoding="utf-8") as handle:
            handle.write(COMPOSE)

    def tearDown(self):
        self.tmp.cleanup()

    def test_check_exit_1_and_json_and_sarif(self):
        proc = run_cli(["check", "docker-compose.yml"], self.tmp.name)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("grade", proc.stdout)
        proc = run_cli(["check", "--json", "docker-compose.yml"],
                       self.tmp.name)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["mode"], "check")
        self.assertEqual(payload["counts"].get("CRITICAL"), 1)
        proc = run_cli(["check", "--sarif", "docker-compose.yml"],
                       self.tmp.name)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(len(payload["runs"][0]["results"]), 1)

    def test_check_missing_file_exit_2(self):
        proc = run_cli(["check", "nope.yml"], self.tmp.name)
        self.assertEqual(proc.returncode, 2)

    def test_fix_dry_run_writes_nothing_then_apply(self):
        proc = run_cli(["fix"], self.tmp.name)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Dry run", proc.stdout)
        self.assertIn("+      - \"127.0.0.1:5432:5432\"", proc.stdout)
        with open(self.compose, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), COMPOSE)
        proc = run_cli(["fix", "--apply", "--yes"], self.tmp.name)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(self.compose, encoding="utf-8") as handle:
            self.assertIn("127.0.0.1:5432:5432", handle.read())
        self.assertEqual(len(glob.glob(self.compose + ".bak-*")), 1)
        # second run: nothing left to fix
        proc = run_cli(["fix"], self.tmp.name)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Nothing to fix", proc.stdout)

    def test_fix_apply_prompt_abort(self):
        from dockwall.cli import build_parser, run_fix
        args = build_parser().parse_args(
            ["fix", "--apply", self.compose])
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            rc = run_fix(args, input_fn=lambda prompt: "n")
        finally:
            os.chdir(cwd)
        self.assertEqual(rc, 1)
        with open(self.compose, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), COMPOSE)

    def test_watch_once_no_docker_exit_2(self):
        proc = run_cli(
            ["watch", "--once", "--state",
             os.path.join(self.tmp.name, "state.json")],
            self.tmp.name, env_extra={"PATH": "/nonexistent"})
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot verify", proc.stderr)


if __name__ == "__main__":
    unittest.main()
