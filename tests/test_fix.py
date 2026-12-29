import glob
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.config import AllowEntry
from dockwall.fix import (FixOptions, apply_file_fix, docker_run_hints,
                          plan_file_fix)
from dockwall.models import ContainerFact, PortBinding

SAMPLE = """\
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
      - "0.0.0.0:5433:5432"
      - "[::]:5434:5432"
      - "127.0.0.1:15432:5432"
  cache:
    image: redis:7
    ports:
      - 6379:6379
  web:
    image: caddy:2
    ports:
      - "80:80"
      - "443:443"
  api:
    image: myapp:latest
    ports: ["3000:3000"]
"""


class TestPlanFix(unittest.TestCase):
    def test_binds_sensitive_wildcards_only(self):
        result = plan_file_fix("docker-compose.yml", SAMPLE, FixOptions())
        self.assertEqual(result.error, "")
        self.assertIn('-      - "5432:5432"', result.diff)
        self.assertIn('+      - "127.0.0.1:5432:5432"', result.diff)
        self.assertIn('"127.0.0.1:5433:5432"', result.updated)
        self.assertIn('"127.0.0.1:5434:5432"', result.updated)
        self.assertIn("- 127.0.0.1:6379:6379", result.updated)
        # loopback, web and non-sensitive untouched
        self.assertIn('"127.0.0.1:15432:5432"', result.updated)
        self.assertIn('"80:80"', result.updated)
        self.assertIn('"443:443"', result.updated)
        self.assertIn('"3000:3000"', result.updated)
        self.assertEqual(len(result.changes), 4)
        skip_reasons = " ".join(r for _, _, r in result.skips)
        self.assertIn("public web port", skip_reasons)
        self.assertIn("--all", skip_reasons)

    def test_all_flag_binds_non_sensitive(self):
        result = plan_file_fix("c.yml", SAMPLE,
                               FixOptions(include_all=True))
        self.assertIn('"127.0.0.1:3000:3000"', result.updated)
        self.assertIn('"80:80"', result.updated)  # web still left

    def test_include_web(self):
        result = plan_file_fix("c.yml", SAMPLE,
                               FixOptions(include_web=True))
        self.assertIn('"127.0.0.1:80:80"', result.updated)
        self.assertIn('"127.0.0.1:443:443"', result.updated)

    def test_ssh_never_without_flag(self):
        text = """\
services:
  jump:
    image: linuxserver/openssh-server
    ports:
      - "22:2222"
      - "2222:22"
"""
        result = plan_file_fix("c.yml", text, FixOptions(include_all=True))
        self.assertEqual(result.changes, [])
        self.assertIn("SSH", " ".join(r for _, _, r in result.skips))
        result = plan_file_fix(
            "c.yml", text,
            FixOptions(include_all=True, include_ssh=True))
        self.assertEqual(len(result.changes), 2)

    def test_udp_range_and_random_host(self):
        text = """\
services:
  metrics:
    image: prom/statsd-exporter
    ports:
      - "9125:9125/udp"
  db:
    image: postgres:16
    ports:
      - "5432"
      - "8000-8002:8000-8002"
"""
        result = plan_file_fix("c.yml", text, FixOptions(include_all=True))
        self.assertIn('"127.0.0.1:9125:9125/udp"', result.updated)
        self.assertIn('"127.0.0.1::5432"', result.updated)
        self.assertIn('"127.0.0.1:8000-8002:8000-8002"', result.updated)

    def test_long_syntax_insert_and_replace(self):
        text = """\
services:
  admin:
    image: portainer/portainer-ce
    ports:
      - target: 9443
        published: 9443
        protocol: tcp
      - target: 9000
        published: 9000
        host_ip: 0.0.0.0
"""
        result = plan_file_fix("c.yml", text, FixOptions())
        self.assertEqual(len(result.changes), 2)
        self.assertIn("        host_ip: 127.0.0.1\n        protocol: tcp",
                      result.updated)
        self.assertNotIn("0.0.0.0", result.updated)

    def test_flow_long_syntax(self):
        text = """\
services:
  db:
    image: postgres:16
    ports:
      - {target: 5432, published: 5432}
"""
        result = plan_file_fix("c.yml", text, FixOptions())
        self.assertIn("{host_ip: 127.0.0.1, target: 5432", result.updated)

    def test_specific_ip_left_alone(self):
        text = """\
services:
  db:
    image: postgres:16
    ports:
      - "100.64.0.5:5432:5432"
"""
        result = plan_file_fix("c.yml", text, FixOptions())
        self.assertEqual(result.changes, [])
        self.assertIn("specific address",
                      " ".join(r for _, _, r in result.skips))

    def test_allowlisted_skipped_expired_not(self):
        entry = AllowEntry({"container": "db", "port": "5432/tcp",
                            "reason": "intentional",
                            "expires": "2999-01-01"})
        result = plan_file_fix("c.yml", SAMPLE, FixOptions(), [entry])
        self.assertIn('"5432:5432"', result.updated)
        self.assertIn("allowlisted",
                      " ".join(r for _, _, r in result.skips))
        expired = AllowEntry({"container": "db", "port": "5432/tcp",
                              "reason": "old", "expires": "2000-01-01"})
        result = plan_file_fix("c.yml", SAMPLE, FixOptions(), [expired])
        self.assertIn('"127.0.0.1:5432:5432"', result.updated)

    def test_nothing_to_fix(self):
        text = """\
services:
  db:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
"""
        result = plan_file_fix("c.yml", text, FixOptions())
        self.assertEqual(result.changes, [])
        self.assertEqual(result.diff, "")
        self.assertEqual(result.updated, text)

    def test_bad_yaml_error_no_changes(self):
        result = plan_file_fix("c.yml", "not: [valid\n", FixOptions())
        # either a parse error or no services; never a rewrite
        self.assertEqual(result.changes, [])
        self.assertEqual(result.updated, "not: [valid\n")


class TestApplyFix(unittest.TestCase):
    def test_apply_writes_backup_and_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "docker-compose.yml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(SAMPLE)
            result = plan_file_fix(path, SAMPLE, FixOptions())
            backup = apply_file_fix(result, now=1767000000)
            self.assertTrue(os.path.isfile(backup))
            with open(backup, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), SAMPLE)
            with open(path, encoding="utf-8") as handle:
                self.assertIn("127.0.0.1:5432:5432", handle.read())
            self.assertEqual(len(glob.glob(path + ".bak-*")), 1)


class TestDockerRunHints(unittest.TestCase):
    def test_non_compose_sensitive_hint(self):
        plain = ContainerFact(
            name="db", image="postgres:16", running=True,
            bindings=[PortBinding(host_ip="0.0.0.0", host_port="5432",
                                  container_port=5432, protocol="tcp")])
        compose = ContainerFact(
            name="shop-db-1", image="postgres:16", running=True,
            labels={"com.docker.compose.project": "shop"},
            bindings=[PortBinding(host_ip="0.0.0.0", host_port="5432",
                                  container_port=5432, protocol="tcp")])
        loopback = ContainerFact(
            name="cache", image="redis:7", running=True,
            bindings=[PortBinding(host_ip="127.0.0.1", host_port="6379",
                                  container_port=6379, protocol="tcp")])
        hints = docker_run_hints([plain, compose, loopback])
        self.assertEqual(len(hints), 1)
        self.assertIn("-p 127.0.0.1:5432:5432", hints[0])


if __name__ == "__main__":
    unittest.main()
