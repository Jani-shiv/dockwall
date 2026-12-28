<div align="center">

# 🧱 THE DOCKWALL GAZETTE

### *What UFW says vs what Docker actually published*

**One read-only command that names every database and admin panel
your firewall was supposed to be hiding.**

</div>

---

> **"UFW said DENY. Postgres was open to the internet."**
>
> You set `ufw deny 5432`. `ufw status` agreed with you. And yet
> Postgres answered the whole internet — because Docker writes its
> own NAT rules and published-port traffic never reaches UFW's
> INPUT chain. Neither tool warns you. DockWall does.

DockWall is a runtime exposure scanner for Docker hosts. (Not to be
confused with *udwall*, a declarative UFW+Docker manager — DockWall
discovers what is already running and compares it against your
firewall's intent.)

```bash
dockwall scan
```

```
DockWall scan — grade F
3 critical, 1 low, 4 ok

SEVERITY  CONTAINER     BIND                UFW    REALITY
--------  ------------  ------------------  -----  -----------------------
CRITICAL  shop-cache-1  0.0.0.0:6379/tcp    DENY   OPEN despite UFW DENY
CRITICAL  shop-db-1     0.0.0.0:5432/tcp    DENY   OPEN despite UFW DENY
CRITICAL  shop-db-1     [::]:5432/tcp       DENY   OPEN despite UFW DENY
OK        caddy         0.0.0.0:443/tcp     ALLOW  public by design
OK        shop-api-1    127.0.0.1:3000/tcp  -      local only

CRITICAL [DW-001] PostgreSQL published on all interfaces
  fix: bind it to loopback: "127.0.0.1:5432:5432" in compose ports …
```

## Install

DockWall is zero-dependency Python (3.9+). Once published:

```bash
pipx install dockwall
# or
pip install dockwall
```

From source today:

```bash
git clone https://github.com/Jani-shiv/dockwall
cd dockwall && pip install -e .
```

## Usage

```bash
dockwall scan              # the table above (also the default command)
dockwall scan --json       # machine-readable, schema-versioned
dockwall scan --quiet      # CRITICAL/HIGH only — cron friendly
dockwall explain DW-003    # plain-language explanation of a rule
```

Exit codes: `0` clean · `1` risky findings · `2` could not verify
(e.g. Docker unreachable). Some checks (UFW, iptables, process names)
need `sudo` for the full picture; without it DockWall lists exactly
what was skipped instead of guessing.

### Allowlist — intentional exposure, with an expiry

```toml
# .dockwall.toml
[[allow]]
port = "443/tcp"
container = "caddy"
reason = "public website"
expires = "2027-01-01"
```

Expired entries stop suppressing and are reported (DW-014), so an
allowlist never becomes a permanent blind spot.

## What it checks

| Rule | Finding |
|---|---|
| DW-001 | Sensitive service (DB/cache/admin/AI — ~35 in the catalogue) on a wildcard bind |
| DW-002 | Non-web wildcard or specific-IP bind |
| DW-003 | UFW says DENY, reality says OPEN (the headline) |
| DW-004 | IPv6-only wildcard — the half-fixed repair |
| DW-005 | UDP / port-range / publish-all exposure |
| DW-006 | Host network mode |
| DW-007 | `docker.sock` or sensitive host path mounted |
| DW-008 | Privileged / dangerous caps / `pid: host` |
| DW-009 | Docker daemon API (2375) exposed |
| DW-010 | macvlan/ipvlan — container sits on the LAN, no host firewall |
| DW-011 | Swarm ingress — port listens on every node |
| DW-012 | Daemon default-bind missing/partial (incl. the Compose trap), old engine |
| DW-013 | Known-default/empty/auth-disabled credential on a public port |
| DW-014 | Allowlist entry expired |

Fingerprinting is by image + container port, never host port alone,
so remapping `15432:5432` does not hide your Postgres. 80/443 are
listed as OK-by-design; loopback binds are OK; LAN/Tailscale binds
are "verify". Every scan ends with an honest disclaimer: a
cloud/provider firewall is not visible from the host, so "OPEN on
host" still needs that layer checked.

## Trust contract

- **Read-only.** v0.1 changes nothing on your machine, ever.
- **Local.** No telemetry, no external port scanning of your server,
  no credential testing. Everything is read from `docker`, `ss`,
  `ufw`, `iptables` and `daemon.json` on the host itself.
- **Secrets stay secret.** Credential checks classify env values
  (empty / known-default / set) and discard them; only key *names*
  ever appear in a report.
- **Honest limits.** Rootless, Docker Desktop, nftables backend,
  firewalld, missing sudo — DockWall labels what it cannot verify
  instead of printing a confident guess. A wrong "SAFE" is worse
  than no tool.

## How is this different?

Pieces of this exist, and DockWall does not claim to be first or
only: static Compose linters flag `0.0.0.0` in files, Docker Bench
warns on wildcard binds among ~117 CIS checks, ufw-docker rewires
routing all-or-nothing. None of them do the one thing DockWall is
built for: a zero-adoption, read-only runtime scan that compares
*what UFW says* against *what Docker published*, names what is open
despite the firewall, and shows the exact fix per service — with an
expiring allowlist so repeat scans stay trustworthy.

## Roadmap

- **v0.2** — `dockwall fix` (dry-run diff → backup + confirm),
  static `dockwall check compose.yaml` preflight for CI, SARIF +
  GitHub Action
- **v0.3** — DOCKER-USER allowlist generator with snapshot/undo,
  watch alerts on new critical exposure, hardening section
  (log rotation, limits, healthchecks)

## Companion tool

[Localhost Atlas](https://github.com/Jani-shiv/localhost-atlas) shows
what runs on your machine. **DockWall shows what's dangerously open.**

## License

MIT — see [LICENSE](LICENSE).
