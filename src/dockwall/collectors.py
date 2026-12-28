"""Local, read-only collectors.

Every collector degrades gracefully: a missing binary, a permission
error or an unreachable daemon becomes a skipped-check entry, never a
crash and never a guess. Nothing here writes anything, and secret
values are never stored or printed (only a state label per env key).
"""
import json
import os
import platform
import re
import shutil
import subprocess

from .models import ContainerFact, Facts, PortBinding

TIMEOUT = 15

KNOWN_DEFAULT_PASSWORDS = {
    "postgres", "password", "admin", "changeme", "change-me", "minioadmin",
    "guest", "root", "123456", "12345678", "secret", "letmein", "default",
    "mysql", "mongo", "redis", "pass", "test", "demo", "example",
}
PASSWORD_KEY_HINTS = ("PASSWORD", "PASSWD", "PWD", "_PASS", "SECRET", "TOKEN")
AUTH_DISABLED_KEYS = {
    "CLICKHOUSE_SKIP_USER_SETUP": {"1", "true", "yes"},
    "ME_CONFIG_BASICAUTH": {"false", "0", "no"},
    "ME_CONFIG_BASICAUTH_ENABLED": {"false", "0", "no"},
    "XPACK_SECURITY_ENABLED": {"false", "0", "no"},
    "DISABLE_SECURITY_PLUGIN": {"true", "1", "yes"},
    "GF_AUTH_ANONYMOUS_ENABLED": {"true", "1", "yes"},
    "N8N_BASIC_AUTH_ACTIVE": {"false", "0", "no"},
}


def run_cmd(argv, timeout=TIMEOUT):
    """Return (returncode, stdout, stderr). rc=-1 when binary missing."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return -1, "", "not found: %s" % argv[0]
    except subprocess.TimeoutExpired:
        return -2, "", "timeout: %s" % " ".join(argv)
    except OSError as exc:
        return -3, "", str(exc)


def credential_state(key, value):
    """Classify an env value without keeping it."""
    upper = key.upper()
    if upper in AUTH_DISABLED_KEYS and value.strip().lower() in AUTH_DISABLED_KEYS[upper]:
        return "auth-disabled"
    if any(hint in upper for hint in PASSWORD_KEY_HINTS):
        if value == "":
            return "empty"
        if value.strip().lower() in KNOWN_DEFAULT_PASSWORDS:
            return "known-default"
        return "set"
    return None


def parse_inspect(raw_list):
    """Parse `docker inspect` JSON (list of dicts) into ContainerFacts."""
    containers = []
    for raw in raw_list or []:
        if not isinstance(raw, dict):
            continue
        config = raw.get("Config") or {}
        host = raw.get("HostConfig") or {}
        state = raw.get("State") or {}
        fact = ContainerFact(
            name=(raw.get("Name") or "").lstrip("/"),
            image=config.get("Image") or "",
            labels=config.get("Labels") or {},
            network_mode=host.get("NetworkMode") or "",
            privileged=bool(host.get("Privileged")),
            cap_add=list(host.get("CapAdd") or []),
            pid_mode=host.get("PidMode") or "",
            running=bool(state.get("Running", True)),
        )
        for mount in raw.get("Mounts") or []:
            fact.mounts.append({
                "source": mount.get("Source") or "",
                "destination": mount.get("Destination") or "",
                "rw": bool(mount.get("RW", True)),
                "type": mount.get("Type") or "",
            })
        bindings = host.get("PortBindings") or {}
        for spec, entries in bindings.items():
            # spec like "5432/tcp" or "5000-5010/udp"
            if "/" in spec:
                port_part, proto = spec.rsplit("/", 1)
            else:
                port_part, proto = spec, "tcp"
            try:
                container_port = int(port_part.split("-")[0])
            except ValueError:
                container_port = 0
            for entry in entries or []:
                fact.bindings.append(PortBinding(
                    host_ip=entry.get("HostIp") or "",
                    host_port=str(entry.get("HostPort") or ""),
                    container_port=container_port,
                    protocol=proto.lower(),
                ))
        fact.exposed_ports = sorted((config.get("ExposedPorts") or {}).keys())
        for item in config.get("Env") or []:
            if "=" in item:
                key, value = item.split("=", 1)
            else:
                key, value = item, ""
            fact.env_keys.append(key)
            state_label = credential_state(key, value)
            if state_label:
                fact.credential_states[key] = state_label
            # value deliberately not stored anywhere
        networks = (raw.get("NetworkSettings") or {}).get("Networks") or {}
        fact.networks = sorted(networks.keys())
        containers.append(fact)
    return containers


def parse_ss(text):
    """Parse `ss -tulnp` output into listener rows."""
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith(("Netid", "State")):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        local = parts[4]
        if ":" not in local:
            continue
        addr, _, port = local.rpartition(":")
        process = ""
        match = re.search(r'users:\(\("([^"]+)"', line)
        if match:
            process = match.group(1)
        rows.append({"protocol": proto, "address": addr.strip("[]"),
                     "port": port, "process": process})
    return rows


def parse_ufw(text):
    """Parse `ufw status numbered` (and plain `ufw status verbose`)."""
    result = {"active": False, "default_in": "", "rules": []}
    if not text:
        return result
    lowered = text.lower()
    if "status: active" in lowered:
        result["active"] = True
    elif "status: inactive" in lowered:
        result["active"] = False
        return result
    match = re.search(r"default:\s*(\w+)\s*\(incoming\)", lowered)
    if match:
        result["default_in"] = match.group(1)
    # Numbered:  [ 1] 5432/tcp    DENY IN    Anywhere
    # Verbose:   5432/tcp    DENY IN    Anywhere
    rule_re = re.compile(
        r"^(?:\[\s*\d+\]\s*)?(\d+(?:-\d+)?)(?:/(tcp|udp))?\s+"
        r"(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\b\s*(.*)$", re.IGNORECASE)
    for line in text.splitlines():
        m = rule_re.match(line.strip())
        if not m:
            continue
        result["rules"].append({
            "port": m.group(1),
            "protocol": (m.group(2) or "any").lower(),
            "action": m.group(3).lower(),
            "direction": m.group(4).lower(),
            "from": m.group(5).strip(),
        })
    return result


def parse_iptables_rules(text):
    """Parse `iptables -S DOCKER-USER` lines."""
    rules = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("-A DOCKER-USER"):
            rules.append(line)
    return rules


def collect_docker(facts):
    if shutil.which("docker") is None:
        facts.docker_error = "docker CLI not found in PATH"
        facts.skip("docker", facts.docker_error)
        return
    rc, out, err = run_cmd(["docker", "ps", "-aq"])
    if rc != 0:
        facts.docker_error = "docker daemon unreachable: %s" % (
            (err or out).strip().splitlines() or ["unknown error"])[0]
        facts.skip("docker", facts.docker_error)
        return
    facts.docker_available = True
    ids = [line.strip() for line in out.splitlines() if line.strip()]
    if ids:
        rc, out, err = run_cmd(["docker", "inspect"] + ids)
        if rc == 0:
            try:
                facts.containers = parse_inspect(json.loads(out))
            except (ValueError, TypeError):
                facts.skip("docker inspect", "could not parse inspect JSON")
        else:
            facts.skip("docker inspect", (err or "inspect failed").strip()[:200])
    # engine / environment facts
    rc, out, _ = run_cmd(["docker", "info", "--format", "{{json .}}"])
    if rc == 0:
        try:
            info = json.loads(out)
        except ValueError:
            info = {}
        facts.engine_version = str(info.get("ServerVersion") or "")
        security = " ".join(info.get("SecurityOptions") or [])
        facts.environment["rootless"] = "rootless" in security
        facts.environment["os"] = info.get("OperatingSystem") or ""
        facts.environment["ostype"] = info.get("OSType") or ""
        backend = info.get("FirewallBackend") or {}
        if isinstance(backend, dict):
            facts.environment["firewall_backend"] = str(backend.get("Driver") or "")
        swarm = info.get("Swarm") or {}
        facts.environment["swarm_active"] = (
            isinstance(swarm, dict) and swarm.get("LocalNodeState") == "active")
    else:
        facts.skip("docker info", "could not read daemon info")
    rc, out, _ = run_cmd(["docker", "context", "show"])
    if rc == 0:
        facts.environment["context"] = out.strip()
    # network drivers for networks actually used
    wanted = sorted({n for c in facts.containers for n in c.networks})
    if wanted:
        rc, out, _ = run_cmd(["docker", "network", "inspect"] + wanted)
        if rc == 0:
            try:
                for net in json.loads(out):
                    facts.network_drivers[net.get("Name") or ""] = net.get("Driver") or ""
            except (ValueError, TypeError):
                facts.skip("docker network inspect", "could not parse JSON")
        else:
            facts.skip("docker network inspect", "network inspect failed")


def collect_sockets(facts):
    if shutil.which("ss") is None:
        facts.skip("ss listeners", "ss (iproute2) not found")
        return
    rc, out, err = run_cmd(["ss", "-tulnp"])
    if rc != 0:
        rc, out, err = run_cmd(["ss", "-tuln"])
        if rc != 0:
            facts.skip("ss listeners", (err or "ss failed").strip()[:200])
            return
        facts.skip("ss process names", "no permission for process names; addresses only")
    facts.listeners = parse_ss(out)


def collect_ufw(facts):
    if shutil.which("ufw") is None:
        facts.skip("ufw intent", "ufw not found (not an Ubuntu/Debian UFW host?)")
        return
    rc, out, err = run_cmd(["ufw", "status", "numbered"])
    if rc != 0 or "permission" in (err or "").lower() or "root" in (err or "").lower():
        facts.skip("ufw intent", "needs sudo to read UFW rules")
        return
    facts.ufw = parse_ufw(out)
    if not facts.ufw.get("active"):
        facts.skip("ufw intent", "UFW is inactive")


def collect_iptables(facts):
    for binary, attr in (("iptables", "docker_user_rules"),
                         ("ip6tables", "docker_user_rules6")):
        if shutil.which(binary) is None:
            facts.skip("%s DOCKER-USER" % binary, "%s not found" % binary)
            continue
        rc, out, err = run_cmd([binary, "-S", "DOCKER-USER"])
        if rc != 0:
            reason = (err or "").strip()
            if ("permission" in reason.lower() or "not permitted" in reason.lower()
                    or "root" in reason.lower() or rc == 4):
                reason = "needs sudo to read %s rules" % binary
            elif "no chain" in reason.lower() or "doesn't exist" in reason.lower():
                reason = "no DOCKER-USER chain (nftables backend or Docker not managing iptables)"
            facts.skip("%s DOCKER-USER" % binary, reason[:200] or "read failed")
            continue
        setattr(facts, attr, parse_iptables_rules(out))


def collect_daemon(facts, path="/etc/docker/daemon.json"):
    if not os.path.exists(path):
        facts.skip("daemon.json audit", "%s not present (daemon defaults apply)" % path)
        return
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except PermissionError:
        facts.skip("daemon.json audit", "needs sudo to read %s" % path)
        return
    except (OSError, ValueError) as exc:
        facts.skip("daemon.json audit", "could not parse %s: %s" % (path, exc))
        return
    facts.daemon_present = True
    if isinstance(data, dict):
        facts.daemon = data


def collect_environment(facts):
    facts.environment.setdefault("platform", platform.system())
    facts.environment["firewalld_present"] = shutil.which("firewall-cmd") is not None
    context = facts.environment.get("context", "")
    os_name = (facts.environment.get("os") or "").lower()
    facts.environment["desktop"] = (
        context in ("desktop-linux", "desktop-windows", "desktop-mac")
        or "docker desktop" in os_name)


def collect_all():
    facts = Facts()
    collect_docker(facts)
    collect_sockets(facts)
    collect_ufw(facts)
    collect_iptables(facts)
    collect_daemon(facts)
    collect_environment(facts)
    return facts
