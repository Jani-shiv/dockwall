import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.catalogue import image_basename, match_service
from dockwall.collectors import (credential_state, parse_inspect,
                                 parse_iptables_rules, parse_ss, parse_ufw)


class TestCatalogue(unittest.TestCase):
    def test_image_basename(self):
        self.assertEqual(image_basename("postgres:16"), "postgres")
        self.assertEqual(image_basename("docker.io/library/redis:7"), "redis")
        self.assertEqual(image_basename("ghcr.io/google/cadvisor:v0.49"), "cadvisor")
        self.assertEqual(image_basename(""), "")

    def test_match_confident(self):
        svc, confident = match_service("postgres:16", 5432)
        self.assertEqual(svc.name, "PostgreSQL")
        self.assertTrue(confident)

    def test_match_remapped_host_port_still_fingerprints(self):
        # fingerprint uses container port, so host remap cannot hide it
        svc, confident = match_service("redis:7", 6379)
        self.assertEqual(svc.name, "Redis/Valkey")
        self.assertTrue(confident)

    def test_unknown_image_known_port_is_hint(self):
        svc, confident = match_service("my/custom-app:1", 5432)
        self.assertEqual(svc.name, "PostgreSQL")
        self.assertFalse(confident)

    def test_unknown_everything(self):
        svc, confident = match_service("my/app:1", 3000)
        self.assertIsNone(svc)
        self.assertFalse(confident)

    def test_catalogue_size(self):
        from dockwall.catalogue import CATALOGUE
        self.assertGreaterEqual(len(CATALOGUE), 30)


class TestCredentialState(unittest.TestCase):
    def test_states(self):
        self.assertEqual(credential_state("POSTGRES_PASSWORD", ""), "empty")
        self.assertEqual(credential_state("POSTGRES_PASSWORD", "postgres"),
                         "known-default")
        self.assertEqual(credential_state("POSTGRES_PASSWORD", "s3cure-random!"),
                         "set")
        self.assertEqual(credential_state("XPACK_SECURITY_ENABLED", "false"),
                         "auth-disabled")
        self.assertIsNone(credential_state("POSTGRES_USER", "shop"))


class TestParseInspect(unittest.TestCase):
    def _raw(self, bindings, env=None, **host_extra):
        host = {"NetworkMode": "bridge", "Privileged": False,
                "CapAdd": None, "PidMode": "", "PortBindings": bindings}
        host.update(host_extra)
        return [{
            "Name": "/db",
            "Config": {"Image": "postgres:16", "Labels": {},
                       "Env": env or [], "ExposedPorts": {"5432/tcp": {}}},
            "HostConfig": host,
            "Mounts": [],
            "State": {"Running": True},
            "NetworkSettings": {"Networks": {"bridge": {}}},
        }]

    def test_ipv4_ipv6_bindings(self):
        facts = parse_inspect(self._raw({"5432/tcp": [
            {"HostIp": "0.0.0.0", "HostPort": "5432"},
            {"HostIp": "::", "HostPort": "5432"}]}))
        self.assertEqual(len(facts[0].bindings), 2)
        self.assertEqual(facts[0].bindings[1].host_ip, "::")
        self.assertEqual(facts[0].name, "db")

    def test_udp_and_range(self):
        facts = parse_inspect(self._raw({
            "53/udp": [{"HostIp": "", "HostPort": "53"}],
            "5000-5010/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5000-5010"}]}))
        protos = {(b.container_port, b.protocol) for b in facts[0].bindings}
        self.assertIn((53, "udp"), protos)
        self.assertIn((5000, "tcp"), protos)

    def test_env_values_never_stored(self):
        facts = parse_inspect(self._raw(
            {}, env=["POSTGRES_PASSWORD=postgres", "API_TOKEN=supersecretvalue"]))
        blob = repr(facts[0].__dict__)
        self.assertNotIn("supersecretvalue", blob)
        self.assertEqual(facts[0].credential_states["POSTGRES_PASSWORD"],
                         "known-default")
        self.assertEqual(facts[0].env_keys, ["POSTGRES_PASSWORD", "API_TOKEN"])

    def test_garbage_input(self):
        self.assertEqual(parse_inspect(None), [])
        self.assertEqual(parse_inspect([None, "x", {}])[0].name, "")


class TestParseSs(unittest.TestCase):
    def test_rows(self):
        rows = parse_ss(
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("docker-proxy",pid=1,fd=4))\n'
            "tcp LISTEN 0 4096 [::]:6379 [::]:* users:((\"docker-proxy\",pid=2,fd=4))\n"
            "udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n")
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["port"], "5432")
        self.assertEqual(rows[0]["process"], "docker-proxy")
        self.assertEqual(rows[1]["address"], "::")
        self.assertEqual(rows[2]["protocol"], "udp")


class TestParseUfw(unittest.TestCase):
    def test_numbered(self):
        parsed = parse_ufw(
            "Status: active\n"
            "Default: deny (incoming), allow (outgoing), deny (routed)\n\n"
            "[ 1] 22/tcp ALLOW IN Anywhere\n"
            "[ 2] 5432/tcp DENY IN Anywhere\n"
            "[ 3] 8000-8010/udp ALLOW IN Anywhere\n")
        self.assertTrue(parsed["active"])
        self.assertEqual(parsed["default_in"], "deny")
        self.assertEqual(len(parsed["rules"]), 3)
        self.assertEqual(parsed["rules"][1]["action"], "deny")

    def test_inactive(self):
        parsed = parse_ufw("Status: inactive\n")
        self.assertFalse(parsed["active"])
        self.assertEqual(parsed["rules"], [])

    def test_empty(self):
        self.assertFalse(parse_ufw("")["active"])


class TestParseIptables(unittest.TestCase):
    def test_rules(self):
        rules = parse_iptables_rules(
            "-N DOCKER-USER\n"
            "-A DOCKER-USER -m conntrack --ctorigdstport 5432 -j DROP\n"
            "-A DOCKER-USER -j RETURN\n")
        self.assertEqual(len(rules), 2)


if __name__ == "__main__":
    unittest.main()
