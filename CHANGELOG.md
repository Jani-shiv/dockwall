# Changelog

## 0.3.0 — 2026-12-31

- `dockwall guard`: DOCKER-USER allowlist generator. Dry-run by
  default — prints exact iptables/ip6tables rules that ACCEPT only
  your `--allow` IPs/CIDRs to sensitive published ports and DROP
  everyone else, matched on `--ctorigdstport` and tagged
  `dockwall-guard` (idempotent re-runs, `guard --undo` removes
  exactly those rules). `--apply` needs root, confirms first
  (`--yes` to skip), snapshots DOCKER-USER to
  `~/.local/state/dockwall/guard-snapshot.json` before writing, and
  rolls back partial applies. SSH and 80/443 are never guarded
  without `--include-ssh` / `--include-web`; allowlisted ports are
  skipped with a reason; IPv6 findings get ip6tables mirrors.
  On the nftables backend (no DOCKER-USER chain) guard refuses
  honestly instead of pretending. Rules are runtime-only
- HTML report: `dockwall scan --html report.html` and
  `dockwall check --html report.html` write one self-contained file
  (inline CSS, no external assets, everything escaped) with the
  grade, summary, findings table and why/fix per finding.
  Exit codes unchanged
- Shell completions: `dockwall completions bash|zsh|fish`, generated
  from one command/flag table
- Homebrew formula (`Formula/dockwall.rb`, for `Jani-shiv/tap`)
  with release steps in `docs/homebrew.md`; the tap formula syncs
  after each PyPI release

## 0.2.0 — 2026-12-29

- `dockwall fix`: dry-run unified diff binding sensitive wildcard
  compose ports to 127.0.0.1 (short + long syntax, ranges, UDP,
  IPv6); `--apply` writes with a timestamped backup and confirmation
  (`--yes` to skip). SSH and 80/443 are never touched without
  `--include-ssh` / `--include-web`; loopback, specific-IP and
  allowlisted binds are left alone. `--all` covers non-sensitive
  non-web ports, `--scan` prints corrected `docker run -p` hints
  for running non-Compose containers
- `dockwall check <compose files...>`: static preflight with no
  Docker daemon, reusing the scan rules/catalogue (sensitive ports,
  privileged, host network, docker.sock, caps, known-default
  credentials), `--json` support, scan-consistent exit codes.
  Zero-dependency YAML-subset parser; `${VAR}` interpolation and
  extends/include are documented as unresolved
- GitHub Action (`action.yml`, composite): `compose-file` and
  `fail-on` inputs, installs from PyPI or a local path
- SARIF 2.1.0 output: `dockwall scan --sarif` and
  `dockwall check --sarif`, DW-001..DW-014 rule metadata,
  severity-mapped levels, compose-file locations for check
- `dockwall watch`: `--interval`, `--webhook` (JSON POST of new
  findings), `--once` cron mode, state file (default
  `~/.local/state/dockwall/state.json`); alerts only on NEW
  critical/high findings, webhook failures retry on the next check
- Animated demo GIF in the README (`assets/demo.gif`)

## 0.1.0 — 2026-12-28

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
