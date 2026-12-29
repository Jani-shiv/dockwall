"""`dockwall fix` — dry-run diff that binds sensitive public compose
ports to 127.0.0.1, applied only with --apply (+ backup + confirm).

Safety rails:
- Dry-run by default; nothing is written without --apply.
- Only wildcard binds (0.0.0.0 / [::] / no host IP) of sensitive
  services are touched. Loopback and specific-IP (LAN/Tailscale)
  binds are left alone.
- SSH (22) and public web ports (80/443) are never touched unless
  --include-ssh / --include-web is passed explicitly.
- Allowlisted ports (unexpired .dockwall.toml entries) are skipped.
- --apply writes a timestamped backup next to the file first.
"""
import difflib
import os
import re
import shutil
import stat
import tempfile
import time
from dataclasses import dataclass, field

from .catalogue import match_service
from .compose import parse_compose_text
from .models import Finding
from .rules import WEB_PORTS, classify_bind

COMPOSE_CANDIDATES = ("compose.yaml", "compose.yml",
                      "docker-compose.yaml", "docker-compose.yml")


@dataclass
class FixOptions:
    include_all: bool = False       # also non-sensitive non-web ports
    include_web: bool = False       # also 80/443
    include_ssh: bool = False       # also 22


@dataclass
class FileFix:
    path: str = ""
    original: str = ""
    updated: str = ""
    changes: list = field(default_factory=list)  # (service, old, new, why)
    skips: list = field(default_factory=list)    # (service, spec, reason)
    error: str = ""

    @property
    def diff(self):
        if self.original == self.updated:
            return ""
        return "".join(difflib.unified_diff(
            self.original.splitlines(keepends=True),
            self.updated.splitlines(keepends=True),
            fromfile="a/%s" % self.path, tofile="b/%s" % self.path))


def discover_compose_files(directory="."):
    for name in COMPOSE_CANDIDATES:
        path = os.path.join(directory, name)
        if os.path.isfile(path):
            return [name if directory == "." else path]
    return []


def _is_ssh(spec):
    return spec.container_port == 22 or \
        spec.host_port.split("-")[0] == "22"


def _is_web(spec):
    return (spec.host_port.split("-")[0], spec.protocol) in WEB_PORTS or \
        (not spec.host_port and spec.container_port in (80, 443))


def port_decision(spec, image, options):
    """Return (should_fix, reason). Reason explains either outcome."""
    scope = classify_bind(spec.host_ip)
    if scope == "loopback":
        return False, "already bound to loopback"
    if scope == "specific":
        return False, ("bound to specific address %s; left alone "
                       "(verify who can route to it)" % spec.host_ip)
    if _is_ssh(spec) and not options.include_ssh:
        return False, "SSH port; never touched without --include-ssh"
    if _is_web(spec) and not options.include_web:
        return False, "public web port; left alone without --include-web"
    if _is_web(spec) and options.include_web:
        return True, "public web port (--include-web)"
    if _is_ssh(spec) and options.include_ssh:
        return True, "SSH port (--include-ssh)"
    svc, confident = match_service(image, spec.container_port)
    if svc is not None:
        label = svc.name if confident else "looks like %s" % svc.name
        return True, "%s on a wildcard bind" % label
    if options.include_all:
        return True, "non-web port on a wildcard bind (--all)"
    return False, ("not a known sensitive service; "
                   "use --all to bind every non-web port")


def _allowlisted(service, spec, entries):
    if not entries:
        return False
    probe = Finding(rule_id="DW-001", severity="CRITICAL", title="",
                    container=service.name, host_port=spec.host_port,
                    container_port=spec.container_port,
                    protocol=spec.protocol)
    return any(entry.matches(probe) and not entry.is_expired()
               for entry in entries)


def rewrite_short(spec):
    """New short-syntax text with a 127.0.0.1 host bind."""
    proto = "" if spec.protocol == "tcp" else "/%s" % spec.protocol
    return "127.0.0.1:%s:%s%s" % (spec.host_port, spec.container_raw, proto)


def _replace_on_line(line, old, new, start=0):
    """Replace old->new in line at/after start; return (line, endpos)."""
    idx = line.find(old, start)
    if idx == -1:
        return None, start
    return line[:idx] + new + line[idx + len(old):], idx + len(new)


def plan_file_fix(path, text, options, allow_entries=None):
    """Compute the fixed text for one compose file (no writes)."""
    result = FileFix(path=path, original=text, updated=text)
    try:
        services, warnings = parse_compose_text(text, path=path)
    except Exception as exc:  # ComposeError and friends
        result.error = str(exc)
        return result
    for warning in warnings:
        result.skips.append(("", "", warning))
    lines = text.split("\n")
    # line edits: {lineno: [(old, new), ...]} applied with a cursor so
    # duplicate port strings on one flow line are handled in order.
    replacements = {}
    insertions = {}   # lineno -> [new lines inserted after it]
    for service in services:
        for spec in service.ports:
            label = spec.raw or spec.bind_label
            if _allowlisted(service, spec, allow_entries):
                result.skips.append(
                    (service.name, label, "allowlisted in .dockwall.toml"))
                continue
            should_fix, reason = port_decision(spec, service.image, options)
            if not should_fix:
                # Only report skips a user might wonder about: wildcard
                # binds we chose not to touch. Loopback is just fine.
                if classify_bind(spec.host_ip) in ("wildcard", "wildcard6",
                                                   "specific"):
                    result.skips.append((service.name, label, reason))
                continue
            if spec.style == "short":
                new_text = rewrite_short(spec)
                replacements.setdefault(spec.line, []).append(
                    (spec.raw, new_text))
                result.changes.append(
                    (service.name, spec.raw, new_text, reason))
            else:
                node = spec.node
                host_ip_node = node.get("host_ip") if node else None
                if host_ip_node is not None:
                    old_value = host_ip_node.as_str()
                    replacements.setdefault(host_ip_node.line, []).append(
                        (old_value, "127.0.0.1"))
                    result.changes.append(
                        (service.name, "host_ip: %s" % old_value,
                         "host_ip: 127.0.0.1", reason))
                elif node is not None and "{" in lines[spec.line - 1] and \
                        node.key_lines.get("target") == spec.line:
                    replacements.setdefault(spec.line, []).append(
                        ("{", "{host_ip: 127.0.0.1, "))
                    result.changes.append(
                        (service.name, label, "host_ip: 127.0.0.1", reason))
                elif node is not None:
                    anchor_key = "published" if node.get("published") \
                        else "target"
                    anchor_line = node.key_lines.get(anchor_key, spec.line)
                    indent = re.match(r"\s*", lines[anchor_line - 1]).group(0)
                    insertions.setdefault(anchor_line, []).append(
                        "%shost_ip: 127.0.0.1" % indent)
                    result.changes.append(
                        (service.name, label, "host_ip: 127.0.0.1", reason))
                else:
                    result.skips.append(
                        (service.name, label,
                         "could not locate long-syntax entry to edit"))
    if not result.changes:
        return result
    new_lines = list(lines)
    for lineno, edits in replacements.items():
        line = new_lines[lineno - 1]
        cursor = 0
        for old, new in edits:
            updated, cursor = _replace_on_line(line, old, new, cursor)
            if updated is None:
                result.error = ("%s:%d: could not find %r to rewrite; "
                                "nothing written" % (path, lineno, old))
                result.updated = result.original
                result.changes = []
                return result
            line = updated
        new_lines[lineno - 1] = line
    for lineno in sorted(insertions, reverse=True):
        for offset, inserted in enumerate(insertions[lineno]):
            new_lines.insert(lineno + offset, inserted)
    result.updated = "\n".join(new_lines)
    return result


def apply_file_fix(result, now=None):
    """Write result.updated with a timestamped backup. Returns backup path."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    backup = "%s.bak-%s" % (result.path, stamp)
    counter = 1
    while os.path.exists(backup):
        backup = "%s.bak-%s-%d" % (result.path, stamp, counter)
        counter += 1
    shutil.copy2(result.path, backup)
    directory = os.path.dirname(os.path.abspath(result.path))
    mode = stat.S_IMODE(os.stat(result.path).st_mode)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".dockwall-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(result.updated)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, result.path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return backup


def docker_run_hints(containers):
    """Corrected `docker run -p` hints for non-Compose containers."""
    hints = []
    for container in containers:
        if not container.running or container.compose_project:
            continue
        for binding in container.bindings:
            if classify_bind(binding.host_ip) not in ("wildcard",
                                                      "wildcard6"):
                continue
            svc, _confident = match_service(container.image,
                                            binding.container_port)
            if svc is None:
                continue
            proto = "" if binding.protocol == "tcp" \
                else "/%s" % binding.protocol
            hints.append(
                "%s (%s): recreate with -p 127.0.0.1:%s:%s%s "
                "(keep your other flags; published ports cannot be "
                "changed on a running container)"
                % (container.name, svc.name,
                   binding.host_port or str(binding.container_port),
                   binding.container_port, proto))
    return hints
