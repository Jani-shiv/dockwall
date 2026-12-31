"""`dockwall guard` — DOCKER-USER allowlist generator.

Docker-published ports bypass UFW's INPUT chain, but forwarded traffic
does pass through the DOCKER-USER chain. Guard generates (dry-run by
default) iptables/ip6tables rules that ACCEPT only the source IPs you
name for each sensitive published port and DROP everyone else, matched
on the original destination port (`--ctorigdstport`, the same signal
the scanner uses to detect mitigation). Every generated rule carries
the comment tag ``dockwall-guard`` so re-runs are idempotent and
``--undo`` can remove exactly DockWall's rules and nothing else.

Honest limits: on the nftables backend there is no DOCKER-USER chain
and guard refuses rather than pretending; loopback binding
(`dockwall fix`) is the portable repair there. Rules are runtime-only
(they do not survive a reboot or Docker restart unless you persist
them with your distro's tooling).
"""
import datetime
import ipaddress
import json
import os
import shlex

TAG = "dockwall-guard"
CHAIN = "DOCKER-USER"
WEB_PORTS = {(80, "tcp"), (443, "tcp"), (443, "udp")}


class GuardError(ValueError):
    pass


def default_guard_state_path():
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser(
        "~/.local/state")
    return os.path.join(base, "dockwall", "guard-snapshot.json")


def parse_allow_sources(values):
    """Validate --allow values into ip_network objects (order kept)."""
    networks = []
    for value in values or []:
        text = (value or "").strip()
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise GuardError(
                "invalid --allow value %r (expected an IP or CIDR, "
                "e.g. 203.0.113.7 or 198.51.100.0/24)" % value)
        # A bare address becomes /32 or /128; a CIDR with host bits set
        # is normalised by strict=False, which is what users mean.
        if network not in networks:
            networks.append(network)
    return networks


def parse_port_spec(spec):
    """'5432' or '5432/udp' -> (5432, 'udp')."""
    text = (spec or "").strip().lower()
    port_text, _, proto = text.partition("/")
    proto = proto or "tcp"
    if proto not in ("tcp", "udp"):
        raise GuardError("invalid --port %r (protocol must be tcp or udp)"
                         % spec)
    try:
        port = int(port_text)
    except ValueError:
        raise GuardError("invalid --port %r (expected e.g. 5432 or "
                         "5353/udp)" % spec)
    if not 1 <= port <= 65535:
        raise GuardError("invalid --port %r (port must be 1-65535)" % spec)
    return port, proto


class GuardTarget:
    def __init__(self, port, protocol="tcp", ipv6=False, label=""):
        self.port = int(port)
        self.protocol = protocol
        self.ipv6 = bool(ipv6)
        self.label = label

    @property
    def binary(self):
        return "ip6tables" if self.ipv6 else "iptables"

    def key(self):
        return (self.port, self.protocol, self.ipv6)

    def describe(self):
        fam = "IPv6" if self.ipv6 else "IPv4"
        base = "%d/%s (%s)" % (self.port, self.protocol, fam)
        return "%s — %s" % (base, self.label) if self.label else base


def _protected_reason(port, protocol, include_ssh, include_web):
    if port == 22 and protocol == "tcp" and not include_ssh:
        return "SSH (22) is never guarded without --include-ssh " \
               "(lockout risk)"
    if (port, protocol) in WEB_PORTS and not include_web:
        return "public web port %d/%s left alone (pass --include-web " \
               "to guard it)" % (port, protocol)
    return ""


def targets_from_findings(findings, include_ssh=False, include_web=False):
    """Sensitive wildcard-published ports from scan findings.

    Returns (targets, skips) where skips are (description, reason).
    """
    targets = []
    seen = set()
    skips = []
    for finding in findings:
        try:
            port = int(finding.host_port)
        except (TypeError, ValueError):
            continue
        bind = finding.bind or ""
        ipv6 = bind.startswith("[::]")
        wildcard = bind.startswith("0.0.0.0:") or ipv6
        label = finding.container or finding.service or finding.title
        desc = "%s %s" % (label, bind)
        if finding.suppressed:
            skips.append((desc, "allowlisted (%s)"
                          % (finding.suppress_reason or "unexpired entry")))
            continue
        if not wildcard:
            continue
        reason = _protected_reason(port, finding.protocol,
                                   include_ssh, include_web)
        if reason:
            skips.append((desc, reason))
            continue
        if "DOCKER-USER rule drops" in (finding.reality or ""):
            skips.append((desc, "already dropped by a DOCKER-USER rule"))
            continue
        if finding.severity not in ("CRITICAL", "HIGH"):
            continue
        target = GuardTarget(port, finding.protocol, ipv6, label)
        if target.key() not in seen:
            seen.add(target.key())
            targets.append(target)
    return targets, skips


def targets_from_ports(specs, entries, include_ssh=False,
                       include_web=False, ipv6=False):
    """Explicit --port targets; allowlist + SSH/web rules still apply."""
    from .models import Finding
    targets = []
    seen = set()
    skips = []
    for spec in specs or []:
        port, protocol = parse_port_spec(spec)
        reason = _protected_reason(port, protocol, include_ssh, include_web)
        if reason:
            skips.append(("%d/%s" % (port, protocol), reason))
            continue
        probe = Finding(rule_id="DW-001", severity="CRITICAL", title="",
                        host_port=str(port), protocol=protocol)
        allowed = [e for e in entries or []
                   if not e.is_expired() and e.matches(probe)]
        if allowed:
            skips.append(("%d/%s" % (port, protocol),
                          "allowlisted (%s)"
                          % (allowed[0].reason or allowed[0].describe())))
            continue
        for is6 in ((False, True) if ipv6 else (False,)):
            target = GuardTarget(port, protocol, is6)
            if target.key() not in seen:
                seen.add(target.key())
                targets.append(target)
    return targets, skips


def _rule_exists(lines, source, port, protocol, action):
    for line in lines or []:
        if TAG not in line:
            continue
        if "-j %s" % action not in line:
            continue
        if "--ctorigdstport %d" % port not in line:
            continue
        if "-p %s" % protocol not in line:
            continue
        if source is None:
            if " -s " not in line:
                return True
        elif " -s %s " % source in line or line.rstrip().endswith(
                "-s %s" % source) or " -s %s -" % source in line:
            return True
    return False


def _insert_command(binary, position, source, target, action):
    argv = [binary, "-I", CHAIN, str(position),
            "-p", target.protocol]
    if source is not None:
        argv += ["-s", source]
    argv += ["-m", "conntrack", "--ctorigdstport", str(target.port),
             "--ctdir", "ORIGINAL",
             "-m", "comment", "--comment", TAG,
             "-j", action]
    return argv


def plan_guard(targets, sources, existing=None):
    """Build insert commands: ACCEPT named sources, then DROP the rest.

    Rules are inserted at the top of DOCKER-USER with increasing
    positions so ACCEPTs land before their DROP and both land before
    the chain's trailing RETURN. Returns (commands, notes).
    """
    existing = existing or {}
    commands = []
    notes = []
    positions = {False: 1, True: 1}
    for target in targets:
        family = 6 if target.ipv6 else 4
        matching = [str(n) for n in sources if n.version == family]
        lines = existing.get(family) or []
        if not matching:
            notes.append(
                "%s: no IPv%d --allow source given, so this generates "
                "a DROP for everyone on that family"
                % (target.describe(), family))
        for source in matching:
            if _rule_exists(lines, source, target.port,
                            target.protocol, "ACCEPT"):
                notes.append("%s: ACCEPT for %s already present "
                             "(%s tag), skipped"
                             % (target.describe(), source, TAG))
                continue
            commands.append(_insert_command(
                target.binary, positions[target.ipv6], source, target,
                "ACCEPT"))
            positions[target.ipv6] += 1
        if _rule_exists(lines, None, target.port, target.protocol, "DROP"):
            notes.append("%s: DROP already present (%s tag), skipped"
                         % (target.describe(), TAG))
            continue
        commands.append(_insert_command(
            target.binary, positions[target.ipv6], None, target, "DROP"))
        positions[target.ipv6] += 1
    return commands, notes


def undo_commands(existing):
    """Delete commands for exactly the dockwall-guard tagged rules."""
    commands = []
    for family, binary in ((4, "iptables"), (6, "ip6tables")):
        for line in (existing or {}).get(family) or []:
            if TAG not in line:
                continue
            try:
                tokens = shlex.split(line)
            except ValueError:
                continue
            if len(tokens) >= 2 and tokens[0] == "-A" and \
                    tokens[1] == CHAIN:
                commands.append([binary, "-D", CHAIN] + tokens[2:])
    return commands


def probe_existing(runner):
    """Read current DOCKER-USER rules. Returns (existing, errors).

    existing: {4: [lines], 6: [lines]} for chains that could be read.
    errors: {4: reason, 6: reason} for chains that could not.
    """
    from .collectors import parse_iptables_rules
    existing = {}
    errors = {}
    for family, binary in ((4, "iptables"), (6, "ip6tables")):
        rc, out, err = runner([binary, "-S", CHAIN])
        if rc == 0:
            existing[family] = parse_iptables_rules(out)
            continue
        reason = (err or "").strip()
        low = reason.lower()
        if rc == -1 or "not found" in low:
            reason = "%s not found" % binary
        elif "no chain" in low or "doesn't exist" in low or \
                "does not exist" in low:
            reason = ("no DOCKER-USER chain (nftables backend or Docker "
                      "not managing iptables)")
        elif "permission" in low or "not permitted" in low or \
                "root" in low or rc == 4:
            reason = "needs sudo to read %s rules" % binary
        errors[family] = reason[:200] or "read failed"
    return existing, errors


def write_snapshot(path, existing, commands):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    payload = {
        "version": 1,
        "created": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "docker_user_rules": (existing or {}).get(4, []),
        "docker_user_rules6": (existing or {}).get(6, []),
        "commands": commands,
    }
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    os.replace(tmp_path, path)
    return path


def _delete_equivalent(insert_argv):
    """-I CHAIN pos <spec> -> -D CHAIN <spec> (rollback of an insert)."""
    if len(insert_argv) >= 4 and insert_argv[1] == "-I":
        return [insert_argv[0], "-D", insert_argv[2]] + insert_argv[4:]
    return None


def apply_commands(commands, runner):
    """Execute commands in order; roll back inserts on failure.

    Returns (ok, message). Rollback deletes already-inserted rules in
    reverse order and reports if that itself fails.
    """
    applied = []
    for argv in commands:
        rc, _out, err = runner(argv)
        if rc != 0:
            rolled_back = []
            rollback_errors = []
            for done in reversed(applied):
                delete = _delete_equivalent(done)
                if delete is None:
                    continue
                rc2, _o2, err2 = runner(delete)
                if rc2 == 0:
                    rolled_back.append(delete)
                else:
                    rollback_errors.append(
                        "%s: %s" % (" ".join(delete),
                                    (err2 or "").strip()[:120]))
            message = "failed: %s (%s)" % (
                " ".join(argv), (err or "").strip()[:200] or "rc=%d" % rc)
            if applied:
                message += "; rolled back %d rule(s)" % len(rolled_back)
            if rollback_errors:
                message += "; ROLLBACK INCOMPLETE: %s" % "; ".join(
                    rollback_errors)
            return False, message
        applied.append(argv)
    return True, "applied %d rule(s)" % len(applied)
