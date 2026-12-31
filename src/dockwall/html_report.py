"""Self-contained HTML report (`scan --html` / `check --html`).

One file, inline CSS, no external assets, every value escaped — safe
to send to a team or attach to a ticket. Newspaper style, like the
README: masthead, big grade, findings table, why/fix per finding.
"""
import datetime
import html

from . import __version__
from .report import DISCLAIMER, summary_counts
from .rules import grade

SEVERITY_CLASS = {
    "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
    "LOW": "low", "INFO": "low", "OK": "ok",
}

CSS = """
body { font-family: Georgia, 'Times New Roman', serif; margin: 0;
  background: #f7f3ea; color: #1a1a1a; }
main { max-width: 960px; margin: 0 auto; padding: 32px 20px 48px; }
.masthead { text-align: center; border-bottom: 4px double #1a1a1a;
  padding-bottom: 14px; }
.masthead h1 { font-size: 40px; margin: 0; letter-spacing: 1px; }
.masthead .tagline { font-style: italic; margin: 6px 0 0; }
.meta { text-align: center; color: #555; font-size: 14px;
  margin: 10px 0 24px; }
.grade-row { display: flex; gap: 24px; align-items: center;
  justify-content: center; margin: 8px 0 24px; }
.grade { font-size: 96px; font-weight: bold; line-height: 1;
  border: 3px solid #1a1a1a; padding: 6px 28px; background: #fff; }
.grade.F, .grade.D { color: #b00020; }
.grade.C { color: #c25e00; }
.grade.B { color: #8a6d00; }
.grade.A { color: #1e7d32; }
.counts { font-size: 18px; }
table { width: 100%; border-collapse: collapse; background: #fff;
  font-size: 15px; }
th, td { border: 1px solid #ccc; padding: 8px 10px; text-align: left;
  vertical-align: top; }
th { background: #1a1a1a; color: #f7f3ea; }
.sev { font-weight: bold; white-space: nowrap; }
.sev.critical { color: #b00020; }
.sev.high { color: #d32f2f; }
.sev.medium { color: #c25e00; }
.sev.low { color: #1565c0; }
.sev.ok { color: #1e7d32; }
tr.suppressed td { color: #777; }
.detail { background: #fff; border: 1px solid #ccc; border-left: 6px
  solid #999; padding: 12px 16px; margin: 14px 0; }
.detail.critical, .detail.high { border-left-color: #b00020; }
.detail.medium { border-left-color: #c25e00; }
.detail h3 { margin: 0 0 8px; font-size: 18px; }
.detail p { margin: 6px 0; }
code { font-family: ui-monospace, Menlo, Consolas, monospace;
  font-size: 0.92em; background: #eee7d6; padding: 1px 4px; }
.notes { margin-top: 28px; font-size: 15px; }
footer { margin-top: 36px; border-top: 1px solid #999; padding-top: 12px;
  color: #555; font-size: 14px; text-align: center; }
"""


def _esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def render_html(findings, facts, heading="DockWall scan",
                generated_at=None):
    generated_at = generated_at or datetime.datetime.now(
        datetime.timezone.utc)
    stamp = generated_at.strftime("%Y-%m-%d %H:%M UTC")
    counts = summary_counts(findings)
    letter = grade(findings) if facts.docker_available else "?"
    bits = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OK",
                "SUPPRESSED"):
        if counts.get(sev):
            bits.append("%d %s" % (counts[sev], sev.lower()))
    summary = ", ".join(bits) if bits else "no findings"

    rows = []
    for finding in findings:
        cls = SEVERITY_CLASS.get(finding.severity, "low")
        label = finding.severity + ("*" if finding.suppressed else "")
        rows.append(
            '<tr%s><td class="sev %s">%s</td><td>%s</td>'
            "<td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
                ' class="suppressed"' if finding.suppressed else "",
                cls, _esc(label), _esc(finding.container or "-"),
                _esc(finding.bind or "-"), _esc(finding.ufw_intent or "-"),
                _esc(finding.reality or finding.title)))
    if rows:
        table = ("<table><thead><tr><th>Severity</th><th>Container</th>"
                 "<th>Bind</th><th>UFW</th><th>Reality</th></tr></thead>"
                 "<tbody>%s</tbody></table>" % "".join(rows))
    else:
        table = "<p>No findings.</p>"

    details = []
    for finding in findings:
        if finding.severity not in ("CRITICAL", "HIGH", "MEDIUM"):
            continue
        if finding.suppressed:
            continue
        cls = SEVERITY_CLASS.get(finding.severity, "low")
        parts = ['<section class="detail %s">' % cls,
                 '<h3><span class="sev %s">%s</span> [%s] %s</h3>' % (
                     cls, _esc(finding.severity), _esc(finding.rule_id),
                     _esc(finding.title))]
        if finding.why:
            parts.append("<p><strong>Why:</strong> %s</p>"
                         % _esc(finding.why))
        if finding.fix_hint:
            parts.append("<p><strong>Fix:</strong> %s</p>"
                         % _esc(finding.fix_hint))
        if finding.location_file:
            parts.append("<p><strong>Location:</strong> <code>%s:%s</code>"
                         "</p>" % (_esc(finding.location_file),
                                   _esc(finding.location_line or "?")))
        parts.append("</section>")
        details.append("".join(parts))

    notes = []
    env = facts.environment or {}
    if env.get("firewall_backend") == "nftables":
        notes.append("nftables firewall backend: there is no DOCKER-USER "
                     "chain; loopback binding (dockwall fix) is the "
                     "portable repair here.")
    if env.get("rootless"):
        notes.append("Rootless Docker: published ports go through "
                     "userspace forwarding and the host firewall does "
                     "apply; verdicts above are conservative.")
    if env.get("desktop"):
        notes.append("Docker Desktop: ports bind on your laptop's LAN "
                     "by default; UFW intent does not apply here.")
    if not facts.docker_available:
        notes.append("Docker could not be verified (%s); the grade is "
                     "unknown, not safe."
                     % (facts.docker_error or "docker unavailable"))
    suppressed = [f for f in findings if f.suppressed]
    if suppressed:
        notes.append("Suppressed by allowlist (*): %d — %s" % (
            len(suppressed),
            "; ".join("%s %s (%s)" % (
                f.container or "-", f.bind,
                f.suppress_reason or "allowlisted") for f in suppressed)))
    notes_html = ""
    if notes or facts.skipped:
        items = ["<li>%s</li>" % _esc(note) for note in notes]
        for item in facts.skipped:
            items.append("<li>Skipped (not verified): %s — %s</li>" % (
                _esc(item.get("check", "")), _esc(item.get("reason", ""))))
        notes_html = ('<section class="notes"><h2>Honest notes</h2>'
                      "<ul>%s</ul></section>" % "".join(items))

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s — grade %s</title>
<style>%s</style>
</head>
<body>
<main>
<header class="masthead">
<h1>THE DOCKWALL GAZETTE</h1>
<p class="tagline">What UFW says vs what Docker actually published</p>
</header>
<p class="meta">%s · generated %s · dockwall %s</p>
<div class="grade-row">
<div class="grade %s">%s</div>
<div class="counts">%s</div>
</div>
%s
%s
%s
<footer>%s<br>Generated locally by DockWall; no telemetry, nothing
left this machine.</footer>
</main>
</body>
</html>
""" % (_esc(heading), _esc(letter), CSS, _esc(heading), _esc(stamp),
       _esc(__version__), _esc(letter), _esc(letter), _esc(summary),
       table, "".join(details), notes_html, _esc(DISCLAIMER))
