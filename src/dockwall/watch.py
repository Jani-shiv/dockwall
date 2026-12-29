"""`dockwall watch` — alert only on NEW critical/high exposure.

State (default ~/.local/state/dockwall/state.json) remembers the
risky findings from the last check. A finding that disappears is
forgotten, so if it comes back it alerts again. With --webhook, the
new findings are POSTed as JSON; if the webhook fails, the state is
not advanced for those findings, so the next run retries the alert
instead of losing it.

--once is the cron-friendly mode: one check, exit 1 when something
new appeared, 0 when nothing new, 2 when Docker cannot be verified.
Without --once it loops every --interval seconds until Ctrl-C.
"""
import datetime
import json
import os
import sys
import time
import urllib.error
import urllib.request

from . import __version__
from .rules import grade

ALERT_SEVERITIES = ("CRITICAL", "HIGH")


def default_state_path():
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser(
        "~/.local/state")
    return os.path.join(base, "dockwall", "state.json")


def finding_key(finding):
    return "|".join([finding.rule_id, finding.container, finding.bind,
                     str(finding.host_port), finding.protocol])


def risky_findings(findings):
    return [f for f in findings
            if not f.suppressed and f.severity in ALERT_SEVERITIES]


def load_state(path):
    """Return (known_keys:set, existed:bool). Corrupt state = fresh."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return set(), False
    keys = data.get("finding_keys") if isinstance(data, dict) else None
    if not isinstance(keys, list):
        return set(), False
    return set(keys), True


def save_state(path, keys):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    payload = {
        "version": 1,
        "updated": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "finding_keys": sorted(keys),
    }
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    os.replace(tmp_path, path)


def post_webhook(url, payload, timeout=10):
    """POST JSON; return (ok, error_message)."""
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json",
                 "User-Agent": "dockwall/%s" % __version__},
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300, \
                "HTTP %s" % response.status
    except urllib.error.HTTPError as exc:
        return False, "HTTP %s" % exc.code
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, str(exc)


def check_once(scan_fn, state_path, webhook_url=None,
               webhook_fn=post_webhook, out=None, err=None):
    """One watch iteration. Returns exit-code-style int.

    scan_fn() -> (findings, facts)
    """
    out = out or sys.stdout
    err = err or sys.stderr
    findings, facts = scan_fn()
    if not facts.docker_available:
        print("dockwall watch: cannot verify Docker exposure — %s"
              % (facts.docker_error or "docker unavailable"), file=err)
        return 2
    risky = risky_findings(findings)
    current_keys = {finding_key(f) for f in risky}
    known_keys, existed = load_state(state_path)
    new = [f for f in risky if finding_key(f) not in known_keys]
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if not new:
        print("%s dockwall watch: grade %s, %d critical/high, "
              "nothing new" % (stamp, grade(findings), len(risky)),
              file=out)
        save_state(state_path, current_keys)
        return 0
    label = "new" if existed else "initial baseline — current"
    print("%s dockwall watch: %d %s critical/high finding(s), grade %s"
          % (stamp, len(new), label, grade(findings)), file=out)
    for finding in new:
        print("  %s [%s] %s (%s) — %s" % (
            finding.severity, finding.rule_id, finding.title,
            finding.container or "-", finding.reality), file=out)
        if finding.fix_hint:
            print("    fix: %s" % finding.fix_hint, file=out)
    if webhook_url:
        payload = {
            "tool": "dockwall",
            "version": __version__,
            "event": "new_findings",
            "grade": grade(findings),
            "findings": [f.to_dict() for f in new],
        }
        ok, detail = webhook_fn(webhook_url, payload)
        if not ok:
            print("dockwall watch: webhook failed (%s); state not "
                  "advanced, will retry next check" % detail, file=err)
            # Keep previously known keys; new ones stay unknown so the
            # alert is retried instead of silently dropped.
            save_state(state_path, known_keys & current_keys)
            return 1
    save_state(state_path, current_keys)
    return 1


def run_watch(scan_fn, state_path, webhook_url=None, interval=300,
              once=False, webhook_fn=post_webhook, sleep_fn=time.sleep,
              out=None, err=None):
    if once:
        return check_once(scan_fn, state_path, webhook_url,
                          webhook_fn=webhook_fn, out=out, err=err)
    out = out or sys.stdout
    print("dockwall watch: checking every %ds, Ctrl-C to stop "
          "(state: %s)" % (interval, state_path), file=out)
    try:
        while True:
            check_once(scan_fn, state_path, webhook_url,
                       webhook_fn=webhook_fn, out=out, err=err)
            sleep_fn(interval)
    except KeyboardInterrupt:
        print("\ndockwall watch: stopped", file=out)
        return 0
