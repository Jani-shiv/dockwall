import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.compose import (ComposeError, check_services,
                              parse_compose_text, parse_short_port,
                              parse_yaml)

SAMPLE = """\
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: postgres
    ports:
      - "5432:5432"
      - "[::]:5433:5432"
  cache:
    image: redis:7
    ports:
      - 6379:6379
      - "127.0.0.1:6380:6379"
  web:
    image: caddy:2
    ports:
      - "80:80"
      - "443:443"
  admin:
    image: portainer/portainer-ce
    ports:
      - target: 9443
        published: 9443
        protocol: tcp
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""


class TestShortPortParsing(unittest.TestCase):
    def test_plain(self):
        spec = parse_short_port("5432:5432")
        self.assertEqual((spec.host_ip, spec.host_port,
                          spec.container_port, spec.protocol),
                         ("", "5432", 5432, "tcp"))

    def test_wildcard_ip(self):
        spec = parse_short_port("0.0.0.0:5432:5432")
        self.assertEqual(spec.host_ip, "0.0.0.0")

    def test_loopback(self):
        spec = parse_short_port("127.0.0.1:15432:5432")
        self.assertEqual((spec.host_ip, spec.host_port),
                         ("127.0.0.1", "15432"))

    def test_ipv6_bracket(self):
        spec = parse_short_port("[::1]:5432:5432")
        self.assertEqual(spec.host_ip, "::1")
        spec = parse_short_port("[::]:5432:5432")
        self.assertEqual(spec.host_ip, "::")

    def test_udp_and_range(self):
        spec = parse_short_port("8125:8125/udp")
        self.assertEqual(spec.protocol, "udp")
        spec = parse_short_port("8000-8010:8000-8010")
        self.assertEqual(spec.host_port, "8000-8010")
        self.assertEqual(spec.container_port, 8000)
        self.assertEqual(spec.container_raw, "8000-8010")

    def test_container_only_random_host(self):
        spec = parse_short_port("5432")
        self.assertEqual(spec.host_port, "")
        self.assertEqual(spec.container_port, 5432)

    def test_empty_host_port_with_ip(self):
        spec = parse_short_port("127.0.0.1::5432")
        self.assertEqual((spec.host_ip, spec.host_port), ("127.0.0.1", ""))

    def test_variable_host_port(self):
        spec = parse_short_port("${DB_PORT:-5432}:5432")
        self.assertEqual(spec.container_port, 5432)


class TestYamlSubset(unittest.TestCase):
    def test_flow_and_anchors_and_merge(self):
        text = """\
x-common: &common
  image: redis:7
  ports: ["6379:6379"]
services:
  cache:
    <<: *common
  other:
    image: nginx
    ports: ["8080:80", "8443:443"]
"""
        services, warnings = parse_compose_text(text, path="c.yml")
        by_name = {s.name: s for s in services}
        self.assertEqual(by_name["cache"].image, "redis:7")
        self.assertEqual(len(by_name["cache"].ports), 1)
        self.assertEqual(len(by_name["other"].ports), 2)

    def test_comments_and_quotes(self):
        text = """\
# leading comment
services:
  db:  # the database
    image: 'postgres:16'  # pinned
    ports:
      - "5432:5432" # TODO: bind loopback
"""
        services, _ = parse_compose_text(text)
        self.assertEqual(services[0].image, "postgres:16")
        self.assertEqual(services[0].ports[0].host_port, "5432")
        self.assertEqual(services[0].ports[0].line, 6)

    def test_sequence_at_key_indent(self):
        text = """\
services:
  db:
    image: postgres
    ports:
    - "5432:5432"
"""
        services, _ = parse_compose_text(text)
        self.assertEqual(len(services[0].ports), 1)

    def test_block_scalar_skipped(self):
        text = """\
services:
  app:
    image: myapp
    command: |
      echo hello
      echo "ports: not yaml"
    ports:
      - "3000:3000"
"""
        services, _ = parse_compose_text(text)
        self.assertEqual(len(services[0].ports), 1)

    def test_environment_list_form(self):
        text = """\
services:
  db:
    image: mysql:8
    environment:
      - MYSQL_ROOT_PASSWORD=
    ports:
      - "3306:3306"
"""
        services, _ = parse_compose_text(text)
        self.assertEqual(
            services[0].credential_states.get("MYSQL_ROOT_PASSWORD"),
            "empty")

    def test_no_services_raises(self):
        with self.assertRaises(ComposeError):
            parse_compose_text("version: '3'\n")

    def test_tabs_raise(self):
        with self.assertRaises(ComposeError):
            parse_yaml("services:\n\tdb:\n")


class TestCheckEvaluation(unittest.TestCase):
    def setUp(self):
        services, self.warnings = parse_compose_text(
            SAMPLE, path="docker-compose.yml")
        self.findings, self.facts = check_services(services)

    def _by(self, container, severity=None):
        return [f for f in self.findings
                if f.container == container
                and (severity is None or f.severity == severity)]

    def test_sensitive_wildcard_critical_with_location(self):
        db = [f for f in self._by("db", "CRITICAL")
              if f.host_port == "5432"]
        self.assertEqual(len(db), 1)
        self.assertEqual(db[0].rule_id, "DW-001")
        self.assertEqual(db[0].location_file, "docker-compose.yml")
        self.assertEqual(db[0].location_line, 7)
        self.assertIn("DW-013", db[0].also)  # known-default password

    def test_ipv6_only_flagged(self):
        v6 = [f for f in self._by("db") if f.host_port == "5433"]
        self.assertEqual(len(v6), 1)
        self.assertIn("DW-004", v6[0].also)

    def test_loopback_ok_web_ok(self):
        self.assertTrue(all(f.severity == "OK" for f in self._by("web")))
        loop = [f for f in self._by("cache") if f.host_port == "6380"]
        self.assertEqual(loop[0].severity, "OK")

    def test_long_syntax_and_docker_sock(self):
        admin = self._by("admin", "CRITICAL")
        rules = {f.rule_id for f in admin}
        self.assertIn("DW-001", rules)
        self.assertIn("DW-007", rules)

    def test_privileged_host_network_caps(self):
        text = """\
services:
  agent:
    image: agent:latest
    privileged: true
    network_mode: host
    pid: host
    cap_add: [NET_ADMIN]
"""
        services, _ = parse_compose_text(text)
        findings, _ = check_services(services)
        rules = {f.rule_id for f in findings}
        self.assertIn("DW-006", rules)
        self.assertIn("DW-008", rules)

    def test_unknown_image_sensitive_port_hint(self):
        text = """\
services:
  mystery:
    image: example/thing:1
    ports:
      - "15432:5432"
"""
        services, _ = parse_compose_text(text)
        findings, _ = check_services(services)
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertIn("PostgreSQL", findings[0].title)

    def test_clean_file_no_risky(self):
        text = """\
services:
  db:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
  web:
    image: caddy:2
    ports:
      - "443:443"
"""
        services, _ = parse_compose_text(text)
        findings, _ = check_services(services)
        self.assertFalse([f for f in findings
                          if f.severity in ("CRITICAL", "HIGH")])


if __name__ == "__main__":
    unittest.main()
