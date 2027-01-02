"""Sensitive-service catalogue.

Fingerprint = image basename pattern + container port. Never host port
alone: a remapped host port must not hide (or invent) a service.
Severity assumes a public bind with default auth.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Service:
    name: str
    ports: tuple          # container ports (ints)
    images: tuple         # substrings matched against image basename/path
    severity: str         # CRITICAL or HIGH on a public bind
    auth_note: str
    category: str = "service"


# ~35 services. Order matters only for overlapping image patterns.
CATALOGUE = [
    Service("PostgreSQL", (5432,), ("postgres", "postgis", "pgvector", "timescale", "postgresql"),
            "CRITICAL", "password required, but tutorial/trust-auth setups are common", "database"),
    Service("MySQL/MariaDB", (3306,), ("mysql", "mariadb", "percona"),
            "CRITICAL", "empty/weak root password in many tutorials", "database"),
    Service("Redis/Valkey", (6379, 16379), ("redis", "valkey"),
            "CRITICAL", "no password by default; Docker image disables protected mode", "database"),
    Service("MongoDB", (27017, 27018, 27019), ("mongo",),
            "CRITICAL", "no auth unless root user was set at first init", "database"),
    Service("Elasticsearch/OpenSearch", (9200, 9300, 9600), ("elasticsearch", "opensearch"),
            "CRITICAL", "older/security-off installs are open; cluster port 9300 must never be public", "database"),
    Service("RabbitMQ", (5672, 15672, 4369, 25672), ("rabbitmq",),
            "CRITICAL", "guest/guest, and the Docker image allows remote guest login", "queue"),
    Service("Kafka", (9092, 9093, 9094, 8083), ("kafka", "cp-kafka", "kafka-connect"),
            "CRITICAL", "PLAINTEXT listener has no auth by default", "queue"),
    Service("etcd", (2379, 2380), ("etcd",),
            "CRITICAL", "auth off by default; often holds Kubernetes secrets", "database"),
    Service("Consul", (8500, 8501, 8600, 8300, 8301, 8302), ("consul",),
            "CRITICAL", "ACLs off by default", "infra"),
    Service("Memcached", (11211,), ("memcached",),
            "CRITICAL", "no auth at all; UDP can be abused for amplification", "database"),
    Service("ClickHouse", (8123, 9000, 9009), ("clickhouse",),
            "CRITICAL", "default user often has an empty password", "database"),
    Service("MinIO", (9000, 9001), ("minio",),
            "CRITICAL", "falls back to minioadmin/minioadmin if unset", "storage"),
    Service("Docker Registry", (5000,), ("registry", "distribution"),
            "CRITICAL", "no auth/TLS by default; push access is supply-chain access", "infra"),
    Service("Portainer", (9443, 9000, 8000, 9001), ("portainer",),
            "CRITICAL", "admin panel with docker.sock behind it = host root", "admin"),
    Service("Traefik dashboard", (8080,), ("traefik",),
            "HIGH", "--api.insecure serves an unauthenticated dashboard/API", "admin"),
    Service("Adminer", (8080,), ("adminer",),
            "HIGH", "database login form with internal database reach", "admin"),
    Service("phpMyAdmin", (80, 443), ("phpmyadmin",),
            "HIGH", "database login form with internal database reach", "admin"),
    Service("Grafana", (3000,), ("grafana",),
            "HIGH", "admin/admin until first login changes it", "admin"),
    Service("Prometheus", (9090,), ("prometheus",),
            "HIGH", "no auth by default", "admin"),
    Service("cAdvisor", (8080,), ("cadvisor",),
            "HIGH", "metrics/API without auth; usually runs privileged", "admin"),
    Service("Jupyter", (8888,), ("jupyter",),
            "CRITICAL", "empty token in compose = unauthenticated remote code execution", "admin"),
    Service("Ollama", (11434,), ("ollama",),
            "CRITICAL", "no auth at all; loopback was the only control", "ai"),
    Service("Docker API", (2375, 2376), ("docker", "dind", "socat", "socket-proxy", "docker-proxy"),
            "CRITICAL", "2375 is unauthenticated host root; 2376 needs TLS verify", "infra"),
    Service("Kubernetes Dashboard", (8443,), ("kubernetesui", "dashboard"),
            "CRITICAL", "privileged service account can mean cluster takeover", "admin"),
    Service("Vault/OpenBao", (8200, 8201), ("vault", "openbao"),
            "CRITICAL", "dev mode / root token exposure opens every secret", "infra"),
    Service("Jenkins", (8080, 50000), ("jenkins",),
            "CRITICAL", "setup-wizard race; authenticated Jenkins is close to RCE", "admin"),
    Service("SonarQube", (9000,), ("sonarqube",),
            "HIGH", "admin/admin until first login changes it", "admin"),
    Service("pgAdmin", (80, 443), ("pgadmin",),
            "CRITICAL", "tutorial credentials are everywhere", "admin"),
    Service("mongo-express", (8081,), ("mongo-express",),
            "CRITICAL", "default admin/pass; auth can be disabled entirely", "admin"),
    Service("redis-commander", (8081,), ("redis-commander", "rediscommander"),
            "CRITICAL", "no auth unless explicitly configured", "admin"),
    Service("Kibana/Dashboards", (5601,), ("kibana", "opensearch-dashboards"),
            "HIGH", "inherits backend auth; security-off means open data", "admin"),
    Service("n8n", (5678,), ("n8n",),
            "CRITICAL", "first visitor claims owner; workflows hold credentials", "admin"),
    Service("code-server", (8080,), ("code-server",),
            "CRITICAL", "--auth none is an unauthenticated IDE plus terminal", "admin"),
    Service("Dockge", (5001,), ("dockge",),
            "HIGH", "compose manager; can edit and start stacks", "admin"),
    Service("Cockpit", (9090,), ("cockpit",),
            "HIGH", "host administration login surface", "admin"),
    Service("Zookeeper", (2181,), ("zookeeper",),
            "HIGH", "often unauthenticated coordination data", "infra"),
    Service("Qdrant", (6333, 6334), ("qdrant",),
            "CRITICAL", "API key off unless explicitly set; full read/write/delete of collections", "ai"),
    Service("Chroma", (8000,), ("chroma",),
            "CRITICAL", "no auth by default; anyone can read/write/delete collections", "ai"),
]

# Ports too generic to hint a service from (any web app uses them).
GENERIC_PORTS = {80, 443, 3000, 8000, 8080, 8443, 8888, 9000, 9090}

# Container port -> likely service, for unknown images.
PORT_HINTS = {}
for _svc in CATALOGUE:
    for _port in _svc.ports:
        PORT_HINTS.setdefault(_port, _svc)


def image_basename(image):
    """'docker.io/library/postgres:16' -> 'postgres'; 'ghcr.io/x/y:1' -> 'y'."""
    if not image:
        return ""
    name = image.split("@")[0]
    # strip tag, but keep registry port colon handling simple
    last = name.rsplit("/", 1)[-1]
    return last.split(":")[0].lower()


def match_service(image, container_port):
    """Return (Service, confident) or (None, False).

    Confident when an image pattern matches and the container port is one
    of the service's ports. Unknown image on a known sensitive container
    port returns the hint service with confident=False.
    """
    base = image_basename(image)
    full = (image or "").lower()
    for svc in CATALOGUE:
        if container_port in svc.ports:
            for pat in svc.images:
                if pat in base or pat in full:
                    return svc, True
    if container_port in GENERIC_PORTS:
        return None, False
    hint = PORT_HINTS.get(container_port)
    if hint is not None:
        return hint, False
    return None, False
