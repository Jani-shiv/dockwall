"""Allowlist (.dockwall.toml) reading.

Format:
    [[allow]]
    port = "443/tcp"          # optional
    container = "caddy"       # optional
    rule = "DW-002"           # optional
    reason = "public site"    # required in spirit; shown in report
    expires = "2027-01-01"    # required; expired entries stop suppressing

tomllib is used when available (Python 3.11+); a small subset parser
covers 3.9/3.10 so the tool stays zero-dependency everywhere.
"""
import datetime
import os
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None


class AllowEntry:
    def __init__(self, data):
        self.port = str(data.get("port") or "")
        self.container = str(data.get("container") or "")
        self.rule = str(data.get("rule") or "")
        self.reason = str(data.get("reason") or "")
        self.expires_raw = str(data.get("expires") or "")
        self.expires = None
        if self.expires_raw:
            try:
                self.expires = datetime.date.fromisoformat(self.expires_raw[:10])
            except ValueError:
                self.expires = None

    def is_expired(self, today=None):
        today = today or datetime.date.today()
        # No/invalid expiry = treated as expired: an allowlist entry must
        # never silently suppress forever.
        return self.expires is None or self.expires < today

    def matches(self, finding):
        if self.rule and self.rule != finding.rule_id and self.rule not in finding.also:
            return False
        if self.container and self.container != finding.container:
            return False
        if self.port:
            want = self.port.lower()
            have = "%s/%s" % (finding.host_port, finding.protocol)
            if want != have and want != str(finding.host_port):
                return False
        return bool(self.rule or self.container or self.port)

    def describe(self):
        bits = [b for b in (self.container, self.port, self.rule) if b]
        return " ".join(bits) or "(empty entry)"


def _parse_subset(text):
    """Parse the [[allow]] subset of TOML: string values only."""
    entries = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[allow]]":
            current = {}
            entries.append(current)
            continue
        if line.startswith("["):
            current = None
            continue
        if current is None:
            continue
        match = re.match(r'^([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*"(.*)"\s*(?:#.*)?$', line)
        if match:
            current[match.group(1)] = match.group(2)
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*'(.*)'\s*(?:#.*)?$", line)
        if match:
            current[match.group(1)] = match.group(2)
    return {"allow": entries}


def load_allowlist(path):
    """Return (entries, error_or_None). Missing file is not an error."""
    if not path or not os.path.exists(path):
        return [], None
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        return [], "could not read allowlist %s: %s" % (path, exc)
    try:
        if tomllib is not None:
            data = tomllib.loads(raw.decode("utf-8"))
        else:
            data = _parse_subset(raw.decode("utf-8"))
    except Exception as exc:  # TOMLDecodeError / UnicodeDecodeError
        return [], "could not parse allowlist %s: %s" % (path, exc)
    entries = [AllowEntry(item) for item in data.get("allow") or []
               if isinstance(item, dict)]
    return entries, None
