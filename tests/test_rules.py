import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.config import AllowEntry
from dockwall.models import ContainerFact, Facts, PortBinding
from dockwall.rules import (classify_bind, docker_user_mitigates, evaluate,
                            grade, ufw_intent_for)

UFW_DENY = {"active": True, "default_in": "deny", "rules": [
    {"port": "22", "protocol": "tcp", "action": "allow",
     "direction": "in", "from": "Anywhere"},
    {"port": "5432", "protocol": "tcp", "action": "deny",
     "direction": "in", "from": "Anywhere"},
]}


def make_facts(containers, ufw=None, **kw):
    facts = Facts(containers=containers, ufw=ufw or {},
                  docker_available=True, engine_version="29.9.3")
    for key, value in kw.items():
        setattr(facts, key, value)
    return facts


def container(name="db", image="postgres:16", bindings=None, **kw):
    fact = ContainerFact(name=name, image=image,
                         bindings=bindings or [], running=True)
    for key, value in kw.items():
        setattr(fact, key, value)
    return fact


def bind(ip="0.0.0.0", host="5432", container_port=5432, proto="tcp"):
    return PortBinding(host_ip=ip, host_port=host,
                       container_port=container_port, protocol=proto)


class TestClassify(unittest.TestCase):
    def test_scopes(self):
        self.assertEqual(classify_bind(""), "wildcard")
        self.assertEqual(classify_bind("0.0.0.0"), "wildcard")
        self.assertEqual(classify_bind("::"), "wildcard6")
        self.assertEqual(classify_bind("[::]"), "wildcard6")
        self.assertEqual(classify_bind("127.0.0.1"), "loopback")
        self.assertEqual(classify_bind("::1"), "loopback")
        self.assertEqual(classify_bind("192.168.1.10"), "specific")
        self.assertEqual(classify_bind("100.101.1.2"), "specific")


class TestUfwIntent(unittest.TestCase):
    def test_explicit_deny(self):
        intent, denied = ufw_intent_for(UFW_DENY, "5432", "tcp")
        self.assertEqual(intent, "DENY")
        self.assertTrue(denied)

    def test_default_deny(self):
        intent, denied = ufw_intent_for(UFW_DENY, "6379", "tcp")
        self.assertTrue(denied)

    def test_allow(self):
        intent, denied = ufw_intent_for(UFW_DENY, "22", "tcp")
        self.assertEqual(intent, "ALLOW")
        self.assertFalse(denied)

    def test_inactive_unknown(self):
        intent, denied = ufw_intent_for({"active": False}, "5432", "tcp")
        self.assertEqual(intent, "unknown")
        self.assertFalse(denied)

    def test_range_rule(self):
        ufw = {"active": True, "default_in": "allow", "rules": [
            {"port": "8000-8010", "protocol": "tcp", "action": "deny",
             "direction": "in", "from": "Anywhere"}]}
        _, denied = ufw_intent_for(ufw, "8005", "tcp")
        self.assertTrue(denied)


class TestDockerUserMitigation(unittest.TestCase):
    def test_drop_original_port(self):
        rules = ["-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 -j DROP"]
        self.assertTrue(docker_user_mitigates(rules, "5432", "tcp"))
        self.assertFalse(docker_user_mitigates(rules, "6379", "tcp"))
        self.assertFalse(docker_user_mitigates(
            ["-A DOCKER-USER -j RETURN"], "5432", "tcp"))


class TestPortRules(unittest.TestCase):
    def test_postgres_ufw_deny_is_critical_mismatch(self):
        facts = make_facts([container(bindings=[bind()])], ufw=UFW_DENY)
        findings = evaluate(facts)
        crit = [f for f in findings if f.severity == "CRITICAL"]
        self.assertEqual(len(crit), 1)
        self.assertEqual(crit[0].rule_id, "DW-001")
        self.assertIn("DW-003", crit[0].also)
        self.assertIn("OPEN despite UFW", crit[0].reality)
        self.assertIn("127.0.0.1:5432:5432", crit[0].fix_hint)
        self.assertEqual(grade(findings), "D")

    def test_loopback_ok(self):
        facts = make_facts([container(bindings=[bind(ip="127.0.0.1")])],
                           ufw=UFW_DENY)
        findings = evaluate(facts)
        port_rows = [f for f in findings if f.container == "db"]
        self.assertEqual(port_rows[0].severity, "OK")

    def test_web_ports_ok(self):
        caddy = container(name="caddy", image="caddy:2", bindings=[
            bind(host="80", container_port=80),
            bind(host="443", container_port=443),
            bind(host="443", container_port=443, proto="udp")])
        findings = evaluate(make_facts([caddy], ufw=UFW_DENY))
        rows = [f for f in findings if f.container == "caddy"]
        self.assertTrue(all(f.severity == "OK" for f in rows))

    def test_unknown_nonweb_wildcard_high(self):
        app = container(name="app", image="my/app:1",
                        bindings=[bind(host="3000", container_port=3000)])
        findings = evaluate(make_facts([app]))
        rows = [f for f in findings if f.container == "app"]
        self.assertEqual(rows[0].severity, "HIGH")
        self.assertEqual(rows[0].rule_id, "DW-002")

    def test_ipv6_only_flagged(self):
        facts = make_facts([container(bindings=[bind(ip="::")])], ufw=UFW_DENY)
        crit = [f for f in evaluate(facts) if f.severity == "CRITICAL"]
        self.assertIn("DW-004", crit[0].also)

    def test_dual_stack_not_ipv6_only(self):
        facts = make_facts([container(bindings=[bind(), bind(ip="::")])],
                           ufw=UFW_DENY)
        for finding in evaluate(facts):
            self.assertNotIn("DW-004", finding.also)

    def test_specific_ip_medium_tailscale(self):
        facts = make_facts([container(bindings=[bind(ip="100.101.1.2")])])
        rows = [f for f in evaluate(facts) if f.container == "db"]
        self.assertEqual(rows[0].severity, "MEDIUM")
        self.assertIn("Tailscale", rows[0].reality)

    def test_udp_flagged_dw005(self):
        dns = container(name="dns", image="pihole/pihole:latest",
                        bindings=[bind(host="53", container_port=53, proto="udp")])
        rows = [f for f in evaluate(make_facts([dns])) if f.container == "dns"]
        self.assertIn("DW-005", rows[0].also)

    def test_known_default_password_escalates(self):
        db = container(bindings=[bind()],
                       credential_states={"POSTGRES_PASSWORD": "known-default"})
        crit = [f for f in evaluate(make_facts([db])) if f.severity == "CRITICAL"]
        self.assertIn("DW-013", crit[0].also)
        self.assertNotIn("postgres", crit[0].why.split("env keys:")[1]
                         .replace("POSTGRES_PASSWORD", ""))

    def test_auth_configured_downgrades_one_level(self):
        db = container(bindings=[bind()],
                       credential_states={"POSTGRES_PASSWORD": "set"})
        rows = [f for f in evaluate(make_facts([db])) if f.container == "db"]
        self.assertEqual(rows[0].severity, "HIGH")

    def test_docker_user_drop_mitigates(self):
        facts = make_facts(
            [container(bindings=[bind()])], ufw=UFW_DENY,
            docker_user_rules=[
                "-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 -j DROP"])
        rows = [f for f in evaluate(facts) if f.container == "db"]
        self.assertEqual(rows[0].severity, "MEDIUM")
        self.assertIn("DOCKER-USER", rows[0].reality)

    def test_stopped_container_ignored(self):
        db = container(bindings=[bind()], running=False)
        rows = [f for f in evaluate(make_facts([db])) if f.container == "db"]
        self.assertEqual(rows, [])


class TestContainerRules(unittest.TestCase):
    def test_host_network(self):
        app = container(name="app", image="my/app:1", network_mode="host")
        rows = [f for f in evaluate(make_facts([app])) if f.rule_id == "DW-006"]
        self.assertEqual(rows[0].severity, "HIGH")

    def test_docker_sock_critical(self):
        app = container(name="portainer", image="portainer/portainer-ce:latest",
                        mounts=[{"source": "/var/run/docker.sock",
                                 "destination": "/var/run/docker.sock",
                                 "rw": True, "type": "bind"}])
        rows = [f for f in evaluate(make_facts([app])) if f.rule_id == "DW-007"]
        self.assertEqual(rows[0].severity, "CRITICAL")

    def test_privileged_and_caps(self):
        app = container(name="app", image="my/app:1", privileged=True,
                        cap_add=["SYS_ADMIN"], pid_mode="host")
        rows = [f for f in evaluate(make_facts([app])) if f.rule_id == "DW-008"]
        self.assertEqual(rows[0].severity, "CRITICAL")

    def test_macvlan_warn(self):
        app = container(name="app", image="my/app:1", networks=["lan"])
        facts = make_facts([app], network_drivers={"lan": "macvlan"})
        rows = [f for f in evaluate(facts) if f.rule_id == "DW-010"]
        self.assertEqual(len(rows), 1)


class TestDaemonRules(unittest.TestCase):
    def test_partial_loopback_trap(self):
        facts = make_facts([], daemon={"ip": "127.0.0.1"}, daemon_present=True)
        rows = [f for f in evaluate(facts) if f.rule_id == "DW-012"]
        self.assertTrue(any("only covers the default bridge" in f.title
                            for f in rows))

    def test_full_default_bind_no_trap(self):
        daemon = {"ip": "127.0.0.1",
                  "default-network-opts": {"bridge": {
                      "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"}}}
        facts = make_facts([], daemon=daemon, daemon_present=True)
        rows = [f for f in evaluate(facts) if f.rule_id == "DW-012"]
        self.assertEqual(rows, [])

    def test_tcp_2375_critical(self):
        facts = make_facts([], daemon={"hosts": ["tcp://0.0.0.0:2375"]},
                           daemon_present=True)
        rows = [f for f in evaluate(facts) if f.rule_id == "DW-009"]
        self.assertEqual(rows[0].severity, "CRITICAL")

    def test_old_engine_warns(self):
        facts = make_facts([], engine_version="24.0.7")
        rows = [f for f in evaluate(facts) if "older than 28" in f.title]
        self.assertEqual(len(rows), 1)


class TestAllowlistAndGrade(unittest.TestCase):
    def test_suppression_and_expiry(self):
        facts = make_facts([container(bindings=[bind()])], ufw=UFW_DENY)
        today = datetime.date(2026, 12, 28)
        live = AllowEntry({"port": "5432/tcp", "container": "db",
                           "reason": "migration window", "expires": "2027-01-15"})
        findings = evaluate(facts, [live], today=today)
        crit = [f for f in findings if f.severity == "CRITICAL"]
        self.assertTrue(crit[0].suppressed)
        self.assertEqual(crit[0].suppress_reason, "migration window")

        expired = AllowEntry({"port": "5432/tcp", "container": "db",
                              "reason": "old", "expires": "2026-01-01"})
        findings = evaluate(make_facts([container(bindings=[bind()])],
                                       ufw=UFW_DENY), [expired], today=today)
        crit = [f for f in findings if f.severity == "CRITICAL"]
        self.assertFalse(crit[0].suppressed)
        self.assertTrue(any(f.rule_id == "DW-014" for f in findings))

    def test_no_expiry_never_suppresses(self):
        entry = AllowEntry({"port": "5432/tcp", "reason": "forever"})
        self.assertTrue(entry.is_expired(datetime.date(2026, 12, 28)))

    def test_grade_scale(self):
        def finding(sev):
            from dockwall.models import Finding
            return Finding(rule_id="DW-001", severity=sev, title="x")
        self.assertEqual(grade([finding("OK")]), "A")
        self.assertEqual(grade([finding("MEDIUM")]), "B")
        self.assertEqual(grade([finding("HIGH")]), "C")
        self.assertEqual(grade([finding("CRITICAL")]), "D")
        self.assertEqual(grade([finding("CRITICAL")] * 3), "F")


class TestVectorDbCatalogue(unittest.TestCase):
    def test_qdrant_and_chroma_match(self):
        from dockwall.catalogue import match_service
        svc, confident = match_service("qdrant/qdrant:v1.12.0", 6333)
        self.assertTrue(confident)
        self.assertEqual(svc.name, "Qdrant")
        svc, confident = match_service("chromadb/chroma:latest", 8000)
        self.assertTrue(confident)
        self.assertEqual(svc.name, "Chroma")
        # Unknown image on Qdrant's port still hints; 8000 stays generic.
        svc, confident = match_service("myapp:1.0", 6333)
        self.assertFalse(confident)
        self.assertEqual(svc.name, "Qdrant")
        self.assertEqual(match_service("myapp:1.0", 8000), (None, False))


if __name__ == "__main__":
    unittest.main()
