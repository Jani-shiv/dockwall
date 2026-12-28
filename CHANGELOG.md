# Changelog

## 0.1.0 — unreleased

First release: read-only runtime exposure scan.

- Intent-vs-reality table: Docker published ports vs UFW rules,
  with DW-003 escalation when UFW says DENY but the port is open
- ~35-service sensitive catalogue fingerprinted by image + container
  port (databases, caches, admin panels, AI services, Docker API)
- IPv6-only, UDP/range, host-network, docker.sock, privileged/caps,
  macvlan/ipvlan and Swarm-ingress detection
- daemon.json audit, including the partial loopback-default trap
  (`"ip"` covers only the default bridge, Compose stays public)
- Known-default/empty/auth-disabled credential escalation
  (env key names only; values never printed or stored)
- A–F grade, `--json` (schema v1), `--quiet`, exit codes 0/1/2
- `.dockwall.toml` allowlist with reason + expiry (DW-014 on expiry)
- `dockwall explain DW-00X` plain-language rule explanations
- Graceful degradation with an explicit skipped-checks list
  (missing tools, no sudo, rootless, Docker Desktop, nftables)
