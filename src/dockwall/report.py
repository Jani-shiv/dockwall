"""Human table + JSON reporting."""
import json

from . import __version__
from .rules import grade

COLORS = {
    "CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m",
    "LOW": "\033[36m", "INFO": "\033[36m", "OK": "\033[32m",
}
RESET = "\033[0m"

DISCLAIMER = ("Note: this is host-level truth. A cloud/provider firewall "
              "(security group etc.) is not visible from here, so "
              "\"OPEN on host\" still needs that layer checked.")


def _paint(text, severity, color):
    if not color:
        return text
    return "%s%s%s" % (COLORS.get(severity, ""), text, RESET)


def _truncate(text, width):
    text = str(text or "")
    if len(text) <= width:
        return text
    return text[:width - 1] + "…"


def summary_counts(findings):
    counts = {}
    for finding in findings:
        if finding.suppressed:
            counts["SUPPRESSED"] = counts.get("SUPPRESSED", 0) + 1
        else:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def render_table(findings, facts, color=True, quiet=False,
                 heading="DockWall scan"):
    counts = summary_counts(findings)
    lines = []
    if facts.docker_available:
        lines.append("%s — grade %s" % (heading, grade(findings)))
    else:
        lines.append("%s — grade ? (Docker not verified)" % heading)
    bits = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OK", "SUPPRESSED"):
        if counts.get(sev):
            bits.append("%d %s" % (counts[sev], sev.lower()))
    lines.append(", ".join(bits) if bits else "no findings")
    lines.append("")

    shown = [f for f in findings
             if not quiet or f.severity in ("CRITICAL", "HIGH")]
    if shown:
        header = ("SEVERITY", "CONTAINER", "BIND", "UFW", "REALITY")
        rows = []
        for f in shown:
            label = f.severity + ("*" if f.suppressed else "")
            rows.append((label, f.container or "-", f.bind or "-",
                         f.ufw_intent or "-", f.reality or f.title))
        widths = [max(len(header[i]), max(len(_truncate(r[i], 44)) for r in rows))
                  for i in range(len(header))]
        widths = [min(w, 44) for w in widths]
        lines.append("  ".join(header[i].ljust(widths[i]) for i in range(5)))
        lines.append("  ".join("-" * widths[i] for i in range(5)))
        for finding, row in zip(shown, rows):
            cells = [_truncate(row[i], widths[i]).ljust(widths[i]) for i in range(5)]
            cells[0] = _paint(cells[0], finding.severity, color)
            lines.append("  ".join(cells).rstrip())
        lines.append("")

    for finding in shown:
        if finding.severity in ("CRITICAL", "HIGH", "MEDIUM") and not finding.suppressed:
            lines.append("%s [%s] %s" % (
                _paint(finding.severity, finding.severity, color),
                finding.rule_id, finding.title))
            if finding.why:
                lines.append("  why: %s" % finding.why)
            if finding.fix_hint:
                lines.append("  fix: %s" % finding.fix_hint)
    suppressed = [f for f in findings if f.suppressed]
    if suppressed:
        lines.append("")
        lines.append("Suppressed by allowlist (*): %d" % len(suppressed))
        for finding in suppressed:
            lines.append("  %s %s — %s" % (
                finding.container or "-", finding.bind,
                finding.suppress_reason or "allowlisted"))

    env = facts.environment or {}
    notes = []
    if env.get("rootless"):
        notes.append("Rootless Docker: published ports go through userspace "
                     "forwarding and the host firewall does apply; verdicts "
                     "above are conservative.")
    if env.get("desktop"):
        notes.append("Docker Desktop: ports bind on your laptop's LAN by "
                     "default; UFW intent does not apply here.")
    if env.get("firewall_backend") == "nftables":
        notes.append("nftables firewall backend: there is no DOCKER-USER "
                     "chain; loopback binding (dockwall fix) is the "
                     "portable repair here.")
    if env.get("firewalld_present"):
        notes.append("firewalld present: Docker's docker zone accepts "
                     "forwarded traffic; public-zone rules do not govern "
                     "published container ports.")
    for note in notes:
        lines.append("")
        lines.append(note)

    if facts.skipped:
        lines.append("")
        lines.append("Skipped checks (not verified):")
        for item in facts.skipped:
            lines.append("  - %s: %s" % (item["check"], item["reason"]))

    lines.append("")
    lines.append(DISCLAIMER)
    risky = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    if risky:
        lines.append("Next: run `dockwall fix` for a dry-run diff that "
                     "binds sensitive ports to 127.0.0.1, then re-scan.")
    return "\n".join(lines) + "\n"


def render_json(findings, facts, mode="scan"):
    payload = {
        "schema_version": 1,
        "tool": "dockwall",
        "mode": mode,
        "version": __version__,
        "grade": grade(findings) if facts.docker_available else None,
        "counts": summary_counts(findings),
        "docker_available": facts.docker_available,
        "engine_version": facts.engine_version,
        "environment": {k: v for k, v in (facts.environment or {}).items()},
        "findings": [f.to_dict() for f in findings],
        "skipped_checks": facts.skipped,
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(payload, indent=2, sort_keys=False) + "\n"
