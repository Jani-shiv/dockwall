import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dockwall.compose import check_services, parse_compose_text
from dockwall.models import Facts, Finding
from dockwall.sarif import render_sarif
from dockwall.watch import check_once, load_state, run_watch


def _finding(severity="CRITICAL", container="db", bind="0.0.0.0:5432/tcp",
             rule="DW-001", suppressed=False):
    return Finding(rule_id=rule, severity=severity,
                   title="PostgreSQL published on all interfaces",
                   container=container, service="PostgreSQL",
                   image="postgres:16", bind=bind, host_port="5432",
                   container_port=5432, protocol="tcp",
                   ufw_intent="DENY", reality="OPEN despite UFW DENY",
                   why="password required", fix_hint="bind 127.0.0.1",
                   also=["DW-003"], suppressed=suppressed,
                   suppress_reason="intentional" if suppressed else "")


class TestSarif(unittest.TestCase):
    def test_structure_and_levels(self):
        findings = [_finding(),
                    _finding(severity="MEDIUM", container="api",
                             bind="100.64.0.5:3000/tcp", rule="DW-002"),
                    _finding(severity="OK", container="web",
                             bind="0.0.0.0:443/tcp", rule="DW-002")]
        payload = json.loads(render_sarif(findings))
        self.assertEqual(payload["version"], "2.1.0")
        self.assertIn("$schema", payload)
        run = payload["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "DockWall")
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(rule_ids,
                         {"DW-%03d" % n for n in range(1, 15)})
        for rule in driver["rules"]:
            self.assertIn("shortDescription", rule)
            self.assertIn("help", rule)
        results = run["results"]
        self.assertEqual(len(results), 2)  # OK finding excluded
        self.assertEqual(results[0]["level"], "error")
        self.assertEqual(results[1]["level"], "warning")
        self.assertIn("partialFingerprints", results[0])
        self.assertEqual(results[0]["properties"]["severity"], "CRITICAL")

    def test_check_locations_and_suppression(self):
        text = """\
services:
  db:
    image: postgres:16
    ports:
      - "5432:5432"
"""
        services, _ = parse_compose_text(text, path="docker-compose.yml")
        findings, _ = check_services(services)
        payload = json.loads(render_sarif(findings))
        result = payload["runs"][0]["results"][0]
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"],
                         "docker-compose.yml")
        self.assertEqual(location["region"]["startLine"], 5)

        payload = json.loads(render_sarif([_finding(suppressed=True)]))
        result = payload["runs"][0]["results"][0]
        self.assertEqual(result["suppressions"][0]["kind"], "external")


class TestWatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "state.json")
        self.out = io.StringIO()
        self.err = io.StringIO()

    def tearDown(self):
        self.tmp.cleanup()

    def _scan(self, findings, available=True):
        facts = Facts(docker_available=available,
                      docker_error="" if available else "no daemon")
        return lambda: (findings, facts)

    def test_first_run_alerts_then_quiet_then_new(self):
        scan = self._scan([_finding()])
        self.assertEqual(
            check_once(scan, self.state, out=self.out, err=self.err), 1)
        self.assertIn("initial baseline", self.out.getvalue())
        # same finding again: nothing new
        self.assertEqual(
            check_once(scan, self.state, out=self.out, err=self.err), 0)
        self.assertIn("nothing new", self.out.getvalue())
        # a second, new finding appears
        scan2 = self._scan([_finding(),
                            _finding(container="cache",
                                     bind="0.0.0.0:6379/tcp")])
        self.assertEqual(
            check_once(scan2, self.state, out=self.out, err=self.err), 1)
        # finding resolved, then returns: alerts again
        self.assertEqual(
            check_once(self._scan([]), self.state,
                       out=self.out, err=self.err), 0)
        self.assertEqual(
            check_once(scan, self.state, out=self.out, err=self.err), 1)

    def test_webhook_payload_and_failure_retries(self):
        calls = []

        def ok_webhook(url, payload):
            calls.append((url, payload))
            return True, "HTTP 200"

        scan = self._scan([_finding()])
        rc = check_once(scan, self.state, webhook_url="https://x.test/h",
                        webhook_fn=ok_webhook, out=self.out, err=self.err)
        self.assertEqual(rc, 1)
        self.assertEqual(calls[0][1]["event"], "new_findings")
        self.assertEqual(len(calls[0][1]["findings"]), 1)

        # failure: state must not advance, next run retries
        os.unlink(self.state)

        def bad_webhook(url, payload):
            return False, "HTTP 500"

        rc = check_once(scan, self.state, webhook_url="https://x.test/h",
                        webhook_fn=bad_webhook, out=self.out, err=self.err)
        self.assertEqual(rc, 1)
        self.assertIn("webhook failed", self.err.getvalue())
        keys, existed = load_state(self.state)
        self.assertTrue(existed)
        self.assertEqual(keys, set())
        rc = check_once(scan, self.state, webhook_url="https://x.test/h",
                        webhook_fn=ok_webhook, out=self.out, err=self.err)
        self.assertEqual(rc, 1)  # alerted again, not lost

    def test_docker_unavailable_exit_2_state_untouched(self):
        rc = check_once(self._scan([], available=False), self.state,
                        out=self.out, err=self.err)
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(self.state))

    def test_loop_ctrl_c_clean_exit(self):
        calls = {"n": 0}

        def sleep_fn(_seconds):
            calls["n"] += 1
            raise KeyboardInterrupt

        rc = run_watch(self._scan([]), self.state, interval=60,
                       sleep_fn=sleep_fn, out=self.out, err=self.err)
        self.assertEqual(rc, 0)
        self.assertIn("stopped", self.out.getvalue())


if __name__ == "__main__":
    unittest.main()
