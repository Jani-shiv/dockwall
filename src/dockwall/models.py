"""Plain data structures shared by collectors, rules and reporters."""
from dataclasses import dataclass, field, asdict

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "OK"]


def severity_rank(sev):
    return SEVERITIES.index(sev) if sev in SEVERITIES else 99


@dataclass
class PortBinding:
    host_ip: str = ""
    host_port: str = ""
    container_port: int = 0
    protocol: str = "tcp"

    @property
    def bind_label(self):
        ip = self.host_ip or "0.0.0.0"
        if ":" in ip and not ip.startswith("["):
            ip = "[%s]" % ip
        return "%s:%s/%s" % (ip, self.host_port, self.protocol)


@dataclass
class ContainerFact:
    name: str = ""
    image: str = ""
    labels: dict = field(default_factory=dict)
    network_mode: str = ""
    privileged: bool = False
    cap_add: list = field(default_factory=list)
    pid_mode: str = ""
    mounts: list = field(default_factory=list)      # [{source, destination, rw}]
    bindings: list = field(default_factory=list)    # [PortBinding]
    exposed_ports: list = field(default_factory=list)
    env_keys: list = field(default_factory=list)    # key NAMES only
    # key name -> state: empty | known-default | auth-disabled | set
    # Values are inspected transiently by the collector and never stored.
    credential_states: dict = field(default_factory=dict)
    networks: list = field(default_factory=list)
    running: bool = True

    @property
    def compose_project(self):
        return self.labels.get("com.docker.compose.project", "")

    @property
    def compose_service(self):
        return self.labels.get("com.docker.compose.service", "")


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    container: str = ""
    service: str = ""
    image: str = ""
    bind: str = ""
    host_port: str = ""
    container_port: int = 0
    protocol: str = "tcp"
    ufw_intent: str = ""
    reality: str = ""
    why: str = ""
    fix_hint: str = ""
    also: list = field(default_factory=list)        # extra rule IDs that apply
    suppressed: bool = False
    suppress_reason: str = ""
    location_file: str = ""    # compose file for static check findings
    location_line: int = 0     # 1-based line in location_file, 0 = unknown

    def to_dict(self):
        return asdict(self)


@dataclass
class Facts:
    containers: list = field(default_factory=list)
    listeners: list = field(default_factory=list)   # ss rows
    ufw: dict = field(default_factory=dict)         # {active, default_in, rules:[...]}
    docker_user_rules: list = field(default_factory=list)
    docker_user_rules6: list = field(default_factory=list)
    daemon: dict = field(default_factory=dict)      # parsed daemon.json subset
    daemon_present: bool = False
    engine_version: str = ""
    environment: dict = field(default_factory=dict) # rootless/desktop/nftables/...
    network_drivers: dict = field(default_factory=dict)
    skipped: list = field(default_factory=list)     # [{check, reason}]
    docker_available: bool = False
    docker_error: str = ""

    def skip(self, check, reason):
        self.skipped.append({"check": check, "reason": reason})
