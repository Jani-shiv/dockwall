"""Static Compose parsing + preflight check (`dockwall check`).

Zero-dependency means no PyYAML, so this is a focused YAML-subset
parser: block mappings/sequences, flow mappings/sequences, quoted and
plain scalars, comments, anchors/aliases and merge keys, block scalars
(skipped as opaque text). It extracts only what DockWall needs from
each service: image, ports (short + long syntax), privileged,
network_mode, pid, cap_add, volumes and environment key states.

Honest limits (also in the README):
- ${VAR} interpolation is NOT resolved. A variable host IP is treated
  as a specific (unknown) bind; a variable host port still gets
  flagged when the container port is sensitive.
- `extends`, `include` and multi-file merge semantics are not
  resolved; each file is checked as written.
- Exotic YAML (complex keys, multi-line plain scalars with folding,
  custom tags with payloads) may parse approximately. When DockWall
  cannot understand a ports entry it says so instead of guessing.
"""
import re
from dataclasses import dataclass, field

from .catalogue import match_service  # noqa: F401  (re-exported for fix)
from .collectors import credential_state
from .models import ContainerFact, Facts, PortBinding, severity_rank
from .rules import apply_allowlist, evaluate_containers, evaluate_ports


class ComposeError(Exception):
    pass


class Node:
    """A parsed YAML node with its 1-based source line."""

    __slots__ = ("kind", "value", "line", "key_lines")

    def __init__(self, kind, value, line):
        self.kind = kind            # scalar | list | dict | null
        self.value = value          # str | [Node] | {str: Node} | None
        self.line = line
        self.key_lines = {}         # dict kind: key -> line

    def get(self, key, default=None):
        if self.kind == "dict":
            return self.value.get(key, default)
        return default

    def as_str(self, default=""):
        if self.kind == "scalar":
            return self.value
        return default

    def as_bool(self, default=False):
        if self.kind == "scalar":
            lowered = self.value.strip().lower()
            if lowered in ("true", "yes", "on", "1"):
                return True
            if lowered in ("false", "no", "off", "0"):
                return False
        return default


# --------------------------------------------------------------------------
# YAML subset parser
# --------------------------------------------------------------------------

def _strip_comment(text):
    """Remove a trailing # comment outside quotes."""
    in_single = in_double = False
    for idx, ch in enumerate(text):
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == '"' and text[idx - 1] != "\\":
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "#" and (idx == 0 or text[idx - 1] in " \t"):
            return text[:idx].rstrip()
    return text.rstrip()


def _entries(text):
    """[(indent, content, lineno)] for significant lines."""
    result = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raise ComposeError(
                "line %d: tabs are not valid YAML indentation" % lineno)
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in ("---", "...") or stripped.startswith("--- "):
            if stripped.startswith("--- ") and len(stripped) > 4:
                indent = len(raw) - len(raw.lstrip(" "))
                result.append([indent, stripped[4:].strip(), lineno])
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        content = _strip_comment(raw.strip())
        if content:
            result.append([indent, content, lineno])
    return result


def _split_key(content):
    """'key: value' -> ('key', 'value'); 'key:' -> ('key', ''); else None.

    A colon only counts when followed by a space or end-of-line, so a
    plain scalar like 5432:5432 or /var/run/docker.sock:/sock:ro is
    not mistaken for a mapping.
    """
    in_single = in_double = False
    depth = 0
    for idx, ch in enumerate(content):
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == '"' and content[idx - 1] != "\\":
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            if idx == len(content) - 1:
                return _unquote(content[:idx].strip()), ""
            if content[idx + 1] == " ":
                return (_unquote(content[:idx].strip()),
                        content[idx + 2:].strip())
    return None


def _unquote(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        body = text[1:-1]
        return (body.replace('\\"', '"').replace("\\\\", "\\")
                    .replace("\\n", "\n").replace("\\t", "\t"))
    return text


def _flow_balanced(text):
    depth = 0
    in_single = in_double = False
    for idx, ch in enumerate(text):
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == '"' and text[idx - 1] != "\\":
                in_double = False
        elif ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth <= 0


class _Parser:
    def __init__(self, entries):
        self.entries = entries
        self.anchors = {}

    def parse(self):
        if not self.entries:
            return Node("null", None, 1)
        node, _ = self._block(0, self.entries[0][0])
        return node

    def _block(self, i, indent):
        """Parse a block starting at entry i with the given indent."""
        if i >= len(self.entries):
            return Node("null", None, self.entries[-1][2]), i
        cur_indent, content, lineno = self.entries[i]
        if content == "-" or content.startswith("- "):
            return self._sequence(i, cur_indent)
        if _split_key(content) is not None:
            return self._mapping(i, cur_indent)
        node, i = self._value(i, content, lineno, cur_indent)
        return node, i

    def _sequence(self, i, indent):
        items = []
        start_line = self.entries[i][2]
        while i < len(self.entries):
            cur_indent, content, lineno = self.entries[i]
            if cur_indent != indent or not (
                    content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            if not rest:
                # nested block on following lines
                if i + 1 < len(self.entries) and \
                        self.entries[i + 1][0] > indent:
                    node, i = self._block(i + 1, self.entries[i + 1][0])
                else:
                    node, i = Node("null", None, lineno), i + 1
                items.append(node)
                continue
            # Inline content after '- ': rewrite as a virtual entry
            # indented past the dash, then parse a block there. This
            # makes "- target: 5432" + aligned keys a mapping.
            self.entries[i] = [indent + 2, rest, lineno]
            node, i = self._block(i, indent + 2)
            items.append(node)
        return Node("list", items, start_line), i

    def _mapping(self, i, indent):
        mapping = {}
        key_lines = {}
        start_line = self.entries[i][2]
        while i < len(self.entries):
            cur_indent, content, lineno = self.entries[i]
            if cur_indent != indent:
                break
            split = _split_key(content)
            if split is None:
                break
            key, inline = split
            if inline:
                node, i = self._value(i, inline, lineno, indent)
            elif i + 1 < len(self.entries) and (
                    self.entries[i + 1][0] > indent or
                    (self.entries[i + 1][0] == indent and
                     (self.entries[i + 1][1] == "-" or
                      self.entries[i + 1][1].startswith("- ")))):
                # nested block; a sequence may sit at the key's indent
                node, i = self._block(i + 1, self.entries[i + 1][0])
            else:
                node, i = Node("null", None, lineno), i + 1
            if key == "<<" and node.kind == "dict":
                for merged_key, merged_node in node.value.items():
                    mapping.setdefault(merged_key, merged_node)
                    key_lines.setdefault(merged_key, lineno)
            elif key == "<<" and node.kind == "list":
                for item in node.value:
                    if item.kind == "dict":
                        for merged_key, merged_node in item.value.items():
                            mapping.setdefault(merged_key, merged_node)
            else:
                mapping[key] = node
                key_lines[key] = lineno
        node = Node("dict", mapping, start_line)
        node.key_lines = key_lines
        return node, i

    def _value(self, i, text, lineno, indent):
        """Parse an inline value at entry i; return (node, next_i)."""
        text = text.strip()
        # block scalar: swallow following more-indented lines as opaque
        if text in ("|", ">", "|-", ">-", "|+", ">+") or \
                re.match(r"^[|>][+-]?\d*$", text):
            j = i + 1
            parts = []
            while j < len(self.entries) and self.entries[j][0] > indent:
                parts.append(self.entries[j][1])
                j += 1
            return Node("scalar", "\n".join(parts), lineno), j
        # anchor / tag prefixes
        anchor = None
        while True:
            match = re.match(r"^&([\w.-]+)(?:\s+(.*))?$", text, re.DOTALL)
            if match:
                anchor = match.group(1)
                text = (match.group(2) or "").strip()
                continue
            match = re.match(r"^!{1,2}[\w./-]+(?:\s+(.*))?$", text,
                             re.DOTALL)
            if match:
                text = (match.group(1) or "").strip()
                continue
            break
        if text.startswith("*") and " " not in text:
            target = self.anchors.get(text[1:])
            if target is None:
                raise ComposeError(
                    "line %d: unknown alias %s" % (lineno, text))
            return target, i + 1
        if text and text[0] in "[{":
            # flow value, possibly spanning lines
            j = i
            while not _flow_balanced(text) and j + 1 < len(self.entries):
                j += 1
                text += " " + self.entries[j][1]
            node = self._flow(text, lineno)
            if anchor:
                self.anchors[anchor] = node
            return node, j + 1
        if anchor and not text:
            # "key: &anchor" with the block on following lines
            if i + 1 < len(self.entries) and self.entries[i + 1][0] > indent:
                node, j = self._block(i + 1, self.entries[i + 1][0])
                self.anchors[anchor] = node
                return node, j
            node = Node("null", None, lineno)
            self.anchors[anchor] = node
            return node, i + 1
        if text in ("~", "null", "Null", "NULL", ""):
            node = Node("null", None, lineno)
        else:
            node = Node("scalar", _unquote(text), lineno)
        if anchor:
            self.anchors[anchor] = node
        return node, i + 1

    def _flow(self, text, lineno):
        pos = [0]

        def skip_ws():
            while pos[0] < len(text) and text[pos[0]] in " \t":
                pos[0] += 1

        def parse_value():
            skip_ws()
            if pos[0] >= len(text):
                return Node("null", None, lineno)
            ch = text[pos[0]]
            if ch == "[":
                pos[0] += 1
                items = []
                while True:
                    skip_ws()
                    if pos[0] >= len(text):
                        break
                    if text[pos[0]] == "]":
                        pos[0] += 1
                        break
                    items.append(parse_value())
                    skip_ws()
                    if pos[0] < len(text) and text[pos[0]] == ",":
                        pos[0] += 1
                return Node("list", items, lineno)
            if ch == "{":
                pos[0] += 1
                mapping = {}
                key_lines = {}
                while True:
                    skip_ws()
                    if pos[0] >= len(text):
                        break
                    if text[pos[0]] == "}":
                        pos[0] += 1
                        break
                    key_node = parse_value()
                    skip_ws()
                    if pos[0] < len(text) and text[pos[0]] == ":":
                        pos[0] += 1
                    mapping[key_node.as_str()] = parse_value()
                    key_lines[key_node.as_str()] = lineno
                    skip_ws()
                    if pos[0] < len(text) and text[pos[0]] == ",":
                        pos[0] += 1
                node = Node("dict", mapping, lineno)
                node.key_lines = key_lines
                return node
            if ch in "'\"":
                end = pos[0] + 1
                while end < len(text):
                    if text[end] == ch and text[end - 1] != "\\":
                        break
                    end += 1
                raw = text[pos[0]:end + 1]
                pos[0] = end + 1
                return Node("scalar", _unquote(raw), lineno)
            end = pos[0]
            while end < len(text) and text[end] not in ",]}:":
                end += 1
            raw = text[pos[0]:end].strip()
            pos[0] = end
            if raw in ("~", "null", ""):
                return Node("null", None, lineno)
            return Node("scalar", raw, lineno)

        return parse_value()


def parse_yaml(text):
    return _Parser(_entries(text)).parse()


# --------------------------------------------------------------------------
# Compose model
# --------------------------------------------------------------------------

@dataclass
class PortSpec:
    host_ip: str = ""
    host_port: str = ""            # may be a range or "" (random)
    container_port: int = 0        # first port when a range
    container_raw: str = ""        # as written, may be a range
    protocol: str = "tcp"
    mode: str = ""                 # long syntax: host | ingress
    style: str = "short"           # short | long
    raw: str = ""                  # short-syntax text as written
    line: int = 0
    node: object = None            # source Node (long syntax dict)

    @property
    def bind_label(self):
        ip = self.host_ip or "0.0.0.0"
        if ":" in ip and not ip.startswith("["):
            ip = "[%s]" % ip
        return "%s:%s/%s" % (ip, self.host_port or "(random)", self.protocol)


@dataclass
class ComposeService:
    name: str = ""
    image: str = ""
    line: int = 0
    file: str = ""
    ports: list = field(default_factory=list)       # [PortSpec]
    privileged: bool = False
    network_mode: str = ""
    pid_mode: str = ""
    cap_add: list = field(default_factory=list)
    mounts: list = field(default_factory=list)      # [{source, destination}]
    env_keys: list = field(default_factory=list)
    credential_states: dict = field(default_factory=dict)


def parse_short_port(text, line=0):
    """Parse compose short syntax; return PortSpec or None."""
    raw = str(text).strip()
    if not raw:
        return None
    body = raw
    protocol = "tcp"
    match = re.search(r"/(tcp|udp|sctp)$", body, re.IGNORECASE)
    if match:
        protocol = match.group(1).lower()
        body = body[:match.start()]
    host_ip = ""
    if body.startswith("["):
        end = body.find("]")
        if end == -1:
            return None
        host_ip = body[1:end]
        rest = body[end + 1:]
        if not rest.startswith(":"):
            return None
        parts = rest[1:].split(":")
    else:
        parts = body.split(":")
        if len(parts) >= 3:
            # ip:host:container — an IPv6 literal without brackets
            # would produce more parts; join all but the last two.
            host_ip = ":".join(parts[:-2])
            parts = parts[-2:]
    if len(parts) == 1:
        host_port, container_raw = "", parts[0]
    elif len(parts) == 2:
        host_port, container_raw = parts
    else:
        return None
    container_raw = container_raw.strip()
    host_port = host_port.strip()
    first = container_raw.split("-")[0].strip()
    try:
        container_port = int(first)
    except ValueError:
        container_port = 0
    if not container_raw:
        return None
    return PortSpec(host_ip=host_ip.strip(), host_port=host_port,
                    container_port=container_port,
                    container_raw=container_raw, protocol=protocol,
                    style="short", raw=raw, line=line)


def _parse_long_port(node):
    target = node.get("target")
    published = node.get("published")
    host_ip = node.get("host_ip")
    protocol = node.get("protocol")
    mode = node.get("mode")
    container_raw = target.as_str() if target else ""
    try:
        container_port = int(container_raw.split("-")[0])
    except (ValueError, IndexError):
        container_port = 0
    return PortSpec(
        host_ip=host_ip.as_str() if host_ip else "",
        host_port=published.as_str() if published else "",
        container_port=container_port,
        container_raw=container_raw,
        protocol=(protocol.as_str("tcp") if protocol else "tcp").lower(),
        mode=mode.as_str() if mode else "",
        style="long", raw="", line=node.line, node=node)


def _service_from_node(name, node, path, warnings):
    service = ComposeService(name=name, line=node.line, file=path)
    if node.kind != "dict":
        warnings.append("%s: service %r is not a mapping; skipped"
                        % (path, name))
        return service
    if node.get("extends") is not None:
        warnings.append(
            "%s: service %r uses extends, which check does not resolve; "
            "only what is written here was checked" % (path, name))
    image = node.get("image")
    service.image = image.as_str() if image else ""
    privileged = node.get("privileged")
    service.privileged = privileged.as_bool() if privileged else False
    network_mode = node.get("network_mode")
    service.network_mode = network_mode.as_str() if network_mode else ""
    pid = node.get("pid")
    service.pid_mode = pid.as_str() if pid else ""
    cap_add = node.get("cap_add")
    if cap_add is not None and cap_add.kind == "list":
        service.cap_add = [item.as_str() for item in cap_add.value]
    ports = node.get("ports")
    if ports is not None:
        if ports.kind == "list":
            for item in ports.value:
                if item.kind == "scalar":
                    spec = parse_short_port(item.value, line=item.line)
                    if spec is None:
                        warnings.append(
                            "%s:%d: could not parse ports entry %r; "
                            "not checked" % (path, item.line, item.value))
                    else:
                        service.ports.append(spec)
                elif item.kind == "dict":
                    service.ports.append(_parse_long_port(item))
                else:
                    warnings.append(
                        "%s:%d: unsupported ports entry; not checked"
                        % (path, item.line))
        elif ports.kind == "scalar":
            spec = parse_short_port(ports.value, line=ports.line)
            if spec is not None:
                service.ports.append(spec)
    volumes = node.get("volumes")
    if volumes is not None and volumes.kind == "list":
        for item in volumes.value:
            if item.kind == "scalar":
                source = item.value.split(":")[0]
                service.mounts.append({"source": source,
                                       "destination": ""})
            elif item.kind == "dict":
                source = item.get("source")
                target = item.get("target")
                service.mounts.append({
                    "source": source.as_str() if source else "",
                    "destination": target.as_str() if target else ""})
    environment = node.get("environment")
    pairs = []
    if environment is not None and environment.kind == "list":
        for item in environment.value:
            if item.kind == "scalar" and "=" in item.value:
                pairs.append(item.value.split("=", 1))
            elif item.kind == "scalar":
                pairs.append((item.value, ""))
    elif environment is not None and environment.kind == "dict":
        for key, value_node in environment.value.items():
            pairs.append((key, value_node.as_str()))
    for key, value in pairs:
        service.env_keys.append(key)
        # ${VAR} values are unresolved; classifying them would guess.
        if "${" in value:
            continue
        state = credential_state(key, value)
        if state:
            service.credential_states[key] = state
        # value deliberately not stored anywhere
    return service


def parse_compose_text(text, path="<compose>"):
    """Return (services, warnings). Raises ComposeError on bad YAML."""
    root = parse_yaml(text)
    warnings = []
    if root.kind != "dict":
        raise ComposeError("%s: not a compose file (no top-level mapping)"
                           % path)
    services_node = root.get("services")
    if services_node is None or services_node.kind != "dict":
        raise ComposeError("%s: no services: mapping found" % path)
    services = []
    for name, node in services_node.value.items():
        services.append(_service_from_node(name, node, path, warnings))
    return services, warnings


def parse_compose_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return parse_compose_text(handle.read(), path=path)


# --------------------------------------------------------------------------
# Static check evaluation (reuses the scan rules engine)
# --------------------------------------------------------------------------

def check_services(services, allow_entries=None):
    """Findings for parsed compose services, scan-rule compatible."""
    containers = []
    flat_specs = []          # (service, spec) in binding order
    for service in services:
        fact = ContainerFact(
            name=service.name, image=service.image, running=True,
            network_mode=service.network_mode,
            privileged=service.privileged, cap_add=list(service.cap_add),
            pid_mode=service.pid_mode, mounts=list(service.mounts),
            env_keys=list(service.env_keys),
            credential_states=dict(service.credential_states))
        for spec in service.ports:
            fact.bindings.append(PortBinding(
                host_ip=spec.host_ip,
                host_port=spec.host_port or "(random)",
                container_port=spec.container_port,
                protocol=spec.protocol))
            flat_specs.append((service, spec))
        containers.append(fact)
    facts = Facts(containers=containers, docker_available=True,
                  environment={"mode": "static-check"})
    port_findings = evaluate_ports(facts)
    # evaluate_ports emits exactly one finding per binding, in order.
    for finding, (service, spec) in zip(port_findings, flat_specs):
        finding.location_file = service.file
        finding.location_line = spec.line
        if finding.ufw_intent == "unknown":
            finding.ufw_intent = ""
        if finding.reality == "OPEN on host (all interfaces)":
            finding.reality = "would publish on all interfaces"
        if spec.mode == "ingress" and finding.severity != "OK":
            if "DW-011" not in finding.also:
                finding.also = sorted(finding.also + ["DW-011"])
            finding.reality += " (Swarm ingress: every node)"
    container_findings = evaluate_containers(facts)
    by_name = {s.name: s for s in services}
    for finding in container_findings:
        service = by_name.get(finding.container)
        if service is not None:
            finding.location_file = service.file
            finding.location_line = service.line
    findings = port_findings + container_findings
    if allow_entries:
        findings = apply_allowlist(findings, allow_entries)
    findings.sort(key=lambda f: (f.suppressed, severity_rank(f.severity),
                                 f.container, f.host_port))
    return findings, facts
