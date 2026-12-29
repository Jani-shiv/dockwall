"""SARIF 2.1.0 output (`dockwall scan --sarif`, `dockwall check --sarif`).

For `check`, results carry real compose-file locations, which is what
GitHub code scanning wants. For a host `scan` there is no source file,
so locations use a `dockwall://host` pseudo-artifact and the finding
details ride along in properties.
"""
import hashlib
import json

from . import __version__
from .explain import EXPLANATIONS

LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


def _rules_metadata():
    rules = []
    for rule_id in sorted(EXPLANATIONS):
        title, body = EXPLANATIONS[rule_id]
        rules.append({
            "id": rule_id,
            "name": "".join(word.capitalize()
                            for word in title.replace("/", " ").split()
                            if word.isalnum()),
            "shortDescription": {"text": title},
            "fullDescription": {"text": title},
            "help": {"text": body},
            "helpUri": "https://github.com/Jani-shiv/dockwall",
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["security", "docker", "firewall"]},
        })
    return rules


def _fingerprint(finding):
    key = "|".join([finding.rule_id, finding.container, finding.bind,
                    str(finding.host_port), finding.protocol,
                    finding.location_file])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def render_sarif(findings):
    results = []
    for finding in findings:
        if finding.severity == "OK":
            continue
        message = finding.title
        if finding.why:
            message += ". " + finding.why
        if finding.fix_hint:
            message += " Fix: " + finding.fix_hint
        uri = finding.location_file or "dockwall://host"
        location = {"physicalLocation": {
            "artifactLocation": {"uri": uri}}}
        if finding.location_line:
            location["physicalLocation"]["region"] = {
                "startLine": finding.location_line}
        result = {
            "ruleId": finding.rule_id,
            "level": LEVELS.get(finding.severity, "warning"),
            "message": {"text": message},
            "locations": [location],
            "partialFingerprints": {
                "dockwallFinding/v1": _fingerprint(finding)},
            "properties": {
                "severity": finding.severity,
                "container": finding.container,
                "service": finding.service,
                "image": finding.image,
                "bind": finding.bind,
                "hostPort": finding.host_port,
                "containerPort": finding.container_port,
                "protocol": finding.protocol,
                "ufwIntent": finding.ufw_intent,
                "reality": finding.reality,
                "also": finding.also,
                "suppressed": finding.suppressed,
            },
        }
        if finding.suppressed:
            result["suppressions"] = [{
                "kind": "external",
                "justification": finding.suppress_reason or "allowlisted",
            }]
        results.append(result)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "DockWall",
                "version": __version__,
                "informationUri": "https://github.com/Jani-shiv/dockwall",
                "rules": _rules_metadata(),
            }},
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2) + "\n"
