"""Risk engine: pure functions over collected facts.

Rule IDs are stable (JSON / allowlist / explain depend on them):
  DW-001 sensitive service on wildcard bind
  DW-002 non-web wildcard / specific-IP bind
  DW-003 UFW-DENY intent mismatch (escalation, in `also`)
  DW-004 IPv6-only wildcard
  DW-005 UDP / range / publish-all exposure (in `also`)
  DW-006 host network mode
  DW-007 docker.sock / sensitive mount
  DW-008 privileged / dangerous caps / pid:host
  DW-009 Docker daemon API exposure
  DW-010 macvlan/ipvlan network
  DW-011 Swarm ingress
  DW-012 daemon default-bind missing/partial and daemon config traps
  DW-013 known-default/empty/auth-disabled credential + public port
  DW-014 allowlist entry expired
"""
import ipaddress
import re

from .catalogue import match_service
from .models import Finding, severity_rank

WEB_PORTS = {("80", "tcp"), ("443", "tcp"), ("443", "udp")}
SENSITIVE_MOUNT_SOURCES = ("/", "/etc", "/root", "/var/lib/docker",
                           "/proc", "/sys", "/dev")
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}


def classify_bind(host_ip):
    ip = (host_ip or "").strip().strip("[]")
    if ip in ("", "0.0.0.0", "::", "*"):
        return "wildcard6" if ip == "::" else "wildcard"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "specific"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "wildcard6" if addr.version == 6 else "wildcard"
    return "specific"


def is_tailscale_ip(host_ip):
    try:
        return ipaddress.ip_address((host_ip or "").strip("[]")) in \
            ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def ufw_intent_for(ufw, host_port, protocol):
    """Return (intent_label, denied_bool).

    intent: 'DENY' explicit, 'deny (default)', 'ALLOW', 'no rule',
    'UFW inactive/unknown'.
    """
    if not ufw or not ufw.get("active"):
        return "unknown", False
    try:
        port_num = int(host_port)
    except (TypeError, ValueError):
        port_num = None
    for rule in ufw.get("rules") or []:
        if rule.get("direction") != "in":
            continue
        if rule.get("protocol") not in ("any", protocol):
            continue
        rule_port = rule.get("port") or ""
        matched = False
        if "-" in rule_port and port_num is not None:
            lo, _, hi = rule_port.partition("-")
            try:
                matched = int(lo) <= port_num <= int(hi)
            except ValueError:
                matched = False
        elif rule_port == str(host_port):
            matched = True
        if not matched:
            continue
        action = rule.get("action")
        if action in ("deny", "reject"):
            return "DENY", True
        if action in ("allow", "limit"):
            return "ALLOW", False
    if (ufw.get("default_in") or "") in ("deny", "reject"):
        return "deny (default)", True
    if (ufw.get("default_in") or "") == "allow":
        return "allow (default)", False
    return "no rule", False


def docker_user_mitigates(rules, host_port, protocol):
    """True when a DOCKER-USER DROP/REJECT targets this original port."""
    for line in rules or []:
        if "-j DROP" not in line and "-j REJECT" not in line:
            continue
        match = re.search(r"--ctorigdstport\s+(\d+)", line)
        if match and match.group(1) == str(host_port):
            if ("-p %s" % protocol) in line or "-p " not in line:
                return True
    return False


def _downgrade(severity, floor="MEDIUM"):
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OK"]
    idx = min(order.index(severity) + 1, order.index(floor))
    return order[idx]


def _fix_hint(container, binding, service_name):
    port = binding.host_port or str(binding.container_port)
    proto = "" if binding.protocol == "tcp" else "/%s" % binding.protocol
    hint = ('bind it to loopback: "127.0.0.1:%s:%s%s" in compose ports '
            '(or drop the ports: entry if only other containers need it), '
            'then recreate the container' % (port, binding.container_port, proto))
    if service_name:
        hint += (". If %s was reachable, closing the port is not enough: "
                 "rotate its password and check its logs/users" % service_name)
    return hint


def evaluate_ports(facts):
    findings = []
    # group bindings to spot IPv6-only exposure
    keys = {}
    for container in facts.containers:
        for binding in container.bindings:
            key = (container.name, binding.container_port, binding.protocol,
                   binding.host_port)
            keys.setdefault(key, set()).add(classify_bind(binding.host_ip))

    for container in facts.containers:
        if not container.running:
            continue
        public_credential_risk = [
            key for key, state in container.credential_states.items()
            if state in ("empty", "known-default", "auth-disabled")]
        auth_configured = any(
            state == "set" for state in container.credential_states.values())
        for binding in container.bindings:
            scope = classify_bind(binding.host_ip)
            svc, confident = match_service(container.image, binding.container_port)
            svc_name = svc.name if svc else ""
            intent, denied = ufw_intent_for(facts.ufw, binding.host_port,
                                            binding.protocol)
            is_web = (str(binding.host_port), binding.protocol) in WEB_PORTS
            also = []
            if binding.protocol == "udp" or "-" in str(binding.host_port):
                also.append("DW-005")

            if scope == "loopback":
                findings.append(Finding(
                    rule_id="DW-001" if svc else "DW-002", severity="OK",
                    title="%s on loopback only" % (svc_name or container.name),
                    container=container.name, service=svc_name,
                    image=container.image, bind=binding.bind_label,
                    host_port=binding.host_port,
                    container_port=binding.container_port,
                    protocol=binding.protocol, ufw_intent=intent,
                    reality="local only",
                    why="Only processes on this host can reach it."))
                continue

            if scope == "specific":
                note = "LAN/Tailscale address — verify who can route to it"
                if is_tailscale_ip(binding.host_ip):
                    note = "Tailscale-range address — reachable by your tailnet"
                findings.append(Finding(
                    rule_id="DW-002", severity="MEDIUM",
                    title="%s bound to a specific address" % (svc_name or container.name),
                    container=container.name, service=svc_name,
                    image=container.image, bind=binding.bind_label,
                    host_port=binding.host_port,
                    container_port=binding.container_port,
                    protocol=binding.protocol, ufw_intent=intent,
                    reality=note,
                    why="Not loopback, not wildcard: exposure depends on that network.",
                    fix_hint=_fix_hint(container, binding, svc_name),
                    also=also))
                continue

            # wildcard (v4 or v6)
            key = (container.name, binding.container_port, binding.protocol,
                   binding.host_port)
            scopes = keys.get(key, set())
            ipv6_only = scope == "wildcard6" and "wildcard" not in scopes
            mitigated = docker_user_mitigates(
                facts.docker_user_rules6 if scope == "wildcard6"
                else facts.docker_user_rules,
                binding.host_port, binding.protocol)

            if svc and svc.name == "Docker API":
                rule_id, severity = "DW-009", "CRITICAL"
                title = "Docker API published on all interfaces"
            elif svc:
                rule_id = "DW-001"
                severity = svc.severity
                title = ("%s published on all interfaces" % svc_name if confident
                         else "Port looks like %s, published on all interfaces" % svc_name)
                if not confident and severity == "CRITICAL":
                    severity = "HIGH"
            elif is_web:
                rule_id, severity = "DW-002", "OK"
                title = "Web port published (expected public)"
            else:
                rule_id, severity = "DW-002", "HIGH"
                title = "Non-web port published on all interfaces"

            if ipv6_only and severity != "OK":
                also.append("DW-004")
                title += " (IPv6 only — easy to miss)"
            if denied and severity != "OK":
                also.append("DW-003")
                if severity in ("HIGH", "MEDIUM"):
                    severity = "CRITICAL" if svc else "HIGH"
            if public_credential_risk and svc and severity != "OK":
                also.append("DW-013")
                severity = "CRITICAL"
            elif auth_configured and svc and severity == "CRITICAL" and confident:
                severity = _downgrade(severity)
            if mitigated and severity in ("CRITICAL", "HIGH"):
                severity = "MEDIUM"

            reality = "OPEN on host (all interfaces)"
            if severity == "OK":
                reality = "public by design"
            elif mitigated:
                reality = "published, but a DOCKER-USER rule drops this port"
            elif denied:
                reality = "OPEN despite UFW %s" % intent
            why = ""
            if svc:
                why = "%s: %s." % (svc_name, svc.auth_note)
                if not confident:
                    why += " Image did not match the catalogue; verify what this is."
            elif severity != "OK":
                why = "Anyone who can route to this host can try this port; UFW INPUT rules do not apply to Docker-published ports."
            if public_credential_risk and svc:
                why += (" Credential risk from env keys: %s "
                        "(values never read into the report)."
                        % ", ".join(sorted(public_credential_risk)))
            findings.append(Finding(
                rule_id=rule_id, severity=severity, title=title,
                container=container.name, service=svc_name,
                image=container.image, bind=binding.bind_label,
                host_port=binding.host_port,
                container_port=binding.container_port,
                protocol=binding.protocol, ufw_intent=intent,
                reality=reality, why=why,
                fix_hint="" if severity == "OK" else _fix_hint(container, binding, svc_name),
                also=sorted(set(also))))
    return findings


def evaluate_containers(facts):
    findings = []
    for container in facts.containers:
        if not container.running:
            continue
        if container.network_mode == "host":
            findings.append(Finding(
                rule_id="DW-006", severity="HIGH",
                title="Host network mode",
                container=container.name, image=container.image,
                bind="host netns", reality="shares the host network namespace",
                why="Published-port rules do not apply; the container can also reach host loopback services. UFW INPUT does apply here.",
                fix_hint="remove network_mode: host and publish only the ports it needs, bound to 127.0.0.1 where possible"))
        for mount in container.mounts:
            source = mount.get("source") or ""
            if source.endswith("docker.sock"):
                findings.append(Finding(
                    rule_id="DW-007", severity="CRITICAL",
                    title="docker.sock mounted into container",
                    container=container.name, image=container.image,
                    bind=source, reality="full Docker API = host root",
                    why="Anyone who compromises this container controls the daemon; mounting the socket read-only does not limit the API.",
                    fix_hint="remove the socket mount, or put a restricted socket proxy in front of it"))
            elif source in SENSITIVE_MOUNT_SOURCES or source.endswith("/.ssh"):
                findings.append(Finding(
                    rule_id="DW-007", severity="HIGH",
                    title="Sensitive host path mounted: %s" % source,
                    container=container.name, image=container.image,
                    bind=source, reality="host filesystem reachable from container",
                    why="A container compromise becomes a host compromise.",
                    fix_hint="mount only the specific directory the service needs"))
        caps = {c.upper() for c in container.cap_add}
        if container.privileged or caps & DANGEROUS_CAPS or container.pid_mode == "host":
            bits = []
            if container.privileged:
                bits.append("privileged")
            if caps & DANGEROUS_CAPS:
                bits.append("cap_add %s" % ",".join(sorted(caps & DANGEROUS_CAPS)))
            if container.pid_mode == "host":
                bits.append("pid: host")
            findings.append(Finding(
                rule_id="DW-008",
                severity="CRITICAL" if container.privileged else "HIGH",
                title="Near-host-root container (%s)" % "; ".join(bits),
                container=container.name, image=container.image,
                bind="; ".join(bits), reality="container escape is much easier",
                why="Port binding does not matter if the container itself is effectively host root.",
                fix_hint="drop privileged/caps; add back only the specific capability or device it truly needs"))
        for network in container.networks:
            driver = facts.network_drivers.get(network, "")
            if driver in ("macvlan", "ipvlan"):
                findings.append(Finding(
                    rule_id="DW-010", severity="HIGH",
                    title="%s network: container sits on the LAN" % driver,
                    container=container.name, image=container.image,
                    bind=network, reality="own LAN address; Docker creates no firewall rules for it",
                    why="Host firewall rules do not govern this container at all.",
                    fix_hint="restrict it at the router/switch, or move it to a bridge network with loopback-bound ports"))
    return findings


def evaluate_daemon(facts):
    findings = []
    daemon = facts.daemon or {}
    hosts = daemon.get("hosts") or []
    for host in hosts:
        if isinstance(host, str) and host.startswith("tcp://"):
            port = host.rsplit(":", 1)[-1]
            findings.append(Finding(
                rule_id="DW-009",
                severity="CRITICAL" if port == "2375" else "HIGH",
                title="Docker daemon listening on %s" % host,
                bind=host, host_port=port, reality="daemon API on the network",
                why="2375 has no auth and no TLS: anyone who reaches it owns the host.",
                fix_hint="remove the tcp host; use an SSH context or TLS on 2376 with client verification"))
    if daemon.get("iptables") is False:
        findings.append(Finding(
            rule_id="DW-012", severity="HIGH",
            title="daemon.json sets iptables: false",
            bind="daemon.json", reality="Docker manages no firewall rules",
            why="Bridge networking/masquerading break unless replaced by hand, and unpublished ports can become LAN-reachable.",
            fix_hint="remove iptables:false unless you maintain the full rule set yourself"))
    # default-bind audit (only meaningful when docker is present)
    if facts.docker_available and not facts.environment.get("rootless"):
        default_ip = str(daemon.get("ip") or "")
        network_opts = daemon.get("default-network-opts") or {}
        bridge_opts = {}
        if isinstance(network_opts, dict):
            bridge_opts = network_opts.get("bridge") or {}
        bridge_bind = ""
        if isinstance(bridge_opts, dict):
            bridge_bind = str(bridge_opts.get(
                "com.docker.network.bridge.host_binding_ipv4") or "")
        if default_ip in ("127.0.0.1", "::1") and bridge_bind not in ("127.0.0.1", "::1"):
            findings.append(Finding(
                rule_id="DW-012", severity="MEDIUM",
                title="daemon \"ip\" loopback default only covers the default bridge",
                bind="daemon.json", reality="Compose/user-defined bridge ports still publish on all interfaces",
                why="This is the classic half-applied fix: docker run looks safe, Compose is still public.",
                fix_hint='add default-network-opts bridge host_binding_ipv4 127.0.0.1, restart the daemon, recreate networks/containers'))
        elif default_ip not in ("127.0.0.1", "::1") and bridge_bind not in ("127.0.0.1", "::1"):
            findings.append(Finding(
                rule_id="DW-012", severity="LOW",
                title="No daemon default bind: forgotten 127.0.0.1 publishes to the world",
                bind="daemon.json", reality="every bare \"5432:5432\" binds all interfaces",
                why="One forgotten loopback prefix is all it takes; a daemon default makes the safe thing automatic.",
                fix_hint='set "ip": "127.0.0.1" plus default-network-opts bridge host_binding_ipv4, restart the daemon, recreate networks/containers'))
    version = facts.engine_version or ""
    match = re.match(r"(\d+)\.", version)
    if match and int(match.group(1)) < 28:
        findings.append(Finding(
            rule_id="DW-012", severity="MEDIUM",
            title="Docker Engine %s is older than 28" % version,
            bind="engine", reality="same-LAN hosts could reach loopback-published ports pre-28",
            why="Engine 28 closed the layer-2 loopback reachability hole.",
            fix_hint="upgrade Docker Engine to 28 or newer"))
    if facts.environment.get("swarm_active"):
        findings.append(Finding(
            rule_id="DW-011", severity="INFO",
            title="Swarm mode active: ingress ports listen on every node",
            bind="swarm", reality="published ports use the routing mesh",
            why="A port published on one node answers on all nodes; host-IP binding is not available for ingress mode.",
            fix_hint="publish with mode: host where possible, or filter in DOCKER-USER"))
    return findings


def evaluate_listeners(facts, port_findings=()):
    """Catch a wildcard 2375 listener even without a container row."""
    findings = []
    known = {(f.host_port, f.protocol) for f in port_findings}
    for row in facts.listeners:
        if row.get("port") == "2375" and classify_bind(row.get("address")) in (
                "wildcard", "wildcard6"):
            if ("2375", row.get("protocol")) in known:
                continue
            findings.append(Finding(
                rule_id="DW-009", severity="CRITICAL",
                title="Something listens on 2375 on all interfaces (%s)"
                      % (row.get("process") or "unknown process"),
                bind="%s:2375/%s" % (row.get("address"), row.get("protocol")),
                host_port="2375", protocol=row.get("protocol") or "tcp",
                reality="likely unauthenticated Docker API",
                why="2375 has no auth and no TLS: anyone who reaches it owns the host.",
                fix_hint="remove the tcp daemon host; use an SSH context or TLS"))
    return findings


def apply_allowlist(findings, entries, today=None):
    """Suppress matching findings; expired entries become DW-014."""
    extra = []
    for entry in entries:
        matched = [f for f in findings if entry.matches(f)]
        if entry.is_expired(today):
            if matched:
                extra.append(Finding(
                    rule_id="DW-014", severity="MEDIUM",
                    title="Allowlist entry expired: %s" % entry.describe(),
                    container=entry.container, host_port=(
                        entry.port.split("/")[0] if entry.port else ""),
                    reality="no longer suppressing findings",
                    why="Expiry is the point: intentional exposure must be re-confirmed, not forgotten.",
                    fix_hint="renew it with a new expiry and reason, or fix the exposure"))
            continue
        for finding in matched:
            if finding.severity != "OK":
                finding.suppressed = True
                finding.suppress_reason = entry.reason or "allowlisted"
    return findings + extra


def grade(findings):
    active = [f for f in findings if not f.suppressed]
    critical = sum(1 for f in active if f.severity == "CRITICAL")
    high = sum(1 for f in active if f.severity == "HIGH")
    medium = sum(1 for f in active if f.severity == "MEDIUM")
    if critical >= 3:
        return "F"
    if critical >= 1:
        return "D"
    if high >= 1:
        return "C"
    if medium >= 1:
        return "B"
    return "A"


def evaluate(facts, allow_entries=None, today=None):
    port_findings = evaluate_ports(facts)
    findings = []
    findings.extend(port_findings)
    findings.extend(evaluate_containers(facts))
    findings.extend(evaluate_daemon(facts))
    findings.extend(evaluate_listeners(facts, port_findings))
    if allow_entries:
        findings = apply_allowlist(findings, allow_entries, today=today)
    findings.sort(key=lambda f: (f.suppressed, severity_rank(f.severity),
                                 f.container, f.host_port))
    return findings
