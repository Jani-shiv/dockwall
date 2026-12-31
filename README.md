<div align="center">

# 🧱 THE DOCKWALL GAZETTE

### *What UFW says vs what Docker actually published*

**One command that names every database and admin panel
your firewall was supposed to be hiding — and shows the fix.**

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

![DockWall demo: UFW says DENY, dockwall scan shows Postgres and Redis open anyway](assets/demo.gif)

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

DockWall is zero-dependency Python (3.9+):

```bash
pipx install dockwall
# or
pip install dockwall
# or (macOS/Linux, tap formula syncs after each PyPI release)
brew tap Jani-shiv/tap && brew install dockwall
```

From source:

```bash
git clone https://github.com/Jani-shiv/dockwall
cd dockwall && pip install -e .
```

## Usage

```bash
dockwall scan              # the table above (also the default command)
dockwall scan --json       # machine-readable, schema-versioned
dockwall scan --sarif      # SARIF 2.1.0 for GitHub code scanning
dockwall scan --quiet      # CRITICAL/HIGH only — cron friendly
dockwall check compose.yaml  # static preflight, no Docker daemon needed
dockwall fix               # dry-run diff: bind sensitive ports to 127.0.0.1
dockwall guard --allow 203.0.113.7   # DOCKER-USER allowlist, dry-run
dockwall scan --html report.html     # self-contained HTML report
dockwall watch --once      # alert only on NEW critical/high exposure
dockwall completions zsh   # shell completions (bash|zsh|fish)
dockwall explain DW-003    # plain-language explanation of a rule
```

Exit codes: `0` clean · `1` risky findings · `2` could not verify
(e.g. Docker unreachable). Some checks (UFW, iptables, process names)
need `sudo` for the full picture; without it DockWall lists exactly
what was skipped instead of guessing.

### `dockwall fix` — the repair, as a dry-run diff

`scan` names the problem; `fix` shows the exact edit and, only with
`--apply`, writes it (timestamped backup first, confirmation prompt
unless `--yes`):

```bash
dockwall fix                  # unified diff, nothing written
dockwall fix --apply          # backup + write, then: docker compose up -d
dockwall fix --all            # also bind non-sensitive non-web ports
dockwall fix --scan           # + corrected `docker run -p` hints for
                              #   running non-Compose containers
```

Only wildcard binds of sensitive services are touched. Loopback and
specific-IP (LAN/Tailscale) binds are left alone, allowlisted ports
are skipped, and SSH (22) / public web ports (80/443) are never
touched unless you pass `--include-ssh` / `--include-web` explicitly.
Short syntax (`"5432:5432"`, `"0.0.0.0:5432:5432"`, ranges, `/udp`,
`"[::]:5432:5432"`) and long syntax (`host_ip:`) are both handled.
Exit code is `1` when a dry run found changes, `0` when there is
nothing to fix (or after a successful `--apply`).

### Binding to a Tailscale / specific IP — "verify", not critical

Sometimes a service should be reachable from your other machines but
not from the whole internet. Binding it to one specific interface
address — for example your host's Tailscale IP (`tailscale ip -4`) —
does exactly that:

```yaml
services:
  db:
    image: postgres:16
    ports:
      # Replace 100.101.1.2 with your host's own Tailscale IP.
      - "100.101.1.2:5432:5432"
```

This is neither loopback (`127.0.0.1`, local only) nor a wildcard bind
(`0.0.0.0` / no host IP, every interface). DockWall classifies
specific-IP binds as **DW-002 at MEDIUM severity** — a "verify"
finding, not a CRITICAL one — because the exposure depends on who can
route to that address:

```
SEVERITY  CONTAINER     BIND                    UFW    REALITY
--------  ------------  ----------------------  -----  ---------------------------------------------
MEDIUM    shop-db-1     100.101.1.2:5432/tcp    -      Tailscale-range address — reachable by your tailnet

MEDIUM [DW-002] PostgreSQL bound to a specific address
```

Addresses in the Tailscale range (`100.64.0.0/10`) get the
"Tailscale-range address — reachable by your tailnet" note above;
other specific IPs (for example a LAN address) read "LAN/Tailscale
address — verify who can route to it". Either way, check that the
network really is as private as you think (tailnet ACLs, LAN guests)
before treating the finding as expected. `dockwall fix` leaves
specific-IP binds alone, and if the exposure is deliberate you can
record it in the allowlist with a reason and an expiry (see
"Allowlist" below) instead of ignoring it forever.

### `dockwall guard` — DOCKER-USER allowlist, as a dry run

Some services must stay published (a database your other server
connects to). `guard` generates the firewall rules UFW cannot:
forwarded Docker traffic passes through the `DOCKER-USER` chain, so
guard ACCEPTs only the sources you name and DROPs everyone else,
matched on the original published port:

```bash
dockwall guard --allow 203.0.113.7            # dry run: exact rules
dockwall guard --allow 203.0.113.7 --apply    # root, snapshot first
dockwall guard --undo --apply                 # remove guard's rules
dockwall guard --allow 198.51.100.0/24 --port 5432   # explicit port
```

Every rule is tagged `dockwall-guard`, so re-runs skip rules already
present and `--undo` removes exactly DockWall's rules. `--apply`
confirms first (`--yes` to skip), snapshots the current chain to
`~/.local/state/dockwall/guard-snapshot.json`, and rolls back if a
rule fails halfway. SSH (22) and public web ports (80/443) are never
guarded without `--include-ssh` / `--include-web`, allowlisted ports
are skipped with a reason, and IPv6 exposure gets `ip6tables`
mirrors. Honest limits: on the nftables backend there is no
`DOCKER-USER` chain and guard refuses (use `dockwall fix` there);
rules are runtime-only and do not survive reboot/Docker restart
unless you persist them with your distro's tooling. Dry run exits
`1` when rules would be added, `0` when already guarded.

### HTML report

```bash
dockwall scan --html report.html
dockwall check compose.yaml --html report.html
```

One self-contained file (inline CSS, no external assets, all values
escaped): masthead, big grade, summary counts, findings table, and
why/fix per finding — safe to send to a team or attach to a ticket.
Exit codes are unchanged.

### Shell completions

```bash
eval "$(dockwall completions bash)"                 # bash
dockwall completions zsh > "${fpath[1]}/_dockwall"  # zsh
dockwall completions fish | source                  # fish
```

### `dockwall check` — preflight in CI, before deploy

Static analysis of compose files with no Docker daemon: the same
rules and catalogue as `scan`, applied to what *would* be published.
Privileged/host-network/`docker.sock`/dangerous-cap findings are
included, and known-default credentials in `environment:` escalate
exactly like the runtime scan (values are classified, never printed).

```bash
dockwall check docker-compose.yml
dockwall check --sarif docker-compose.yml > dockwall.sarif
```

Honest limits: `${VAR}` interpolation is not resolved (a variable
host IP counts as an unknown specific bind; a variable host port is
still flagged when the container port is sensitive), and
`extends`/`include`/multi-file merge semantics are not resolved —
each file is checked as written.

As a GitHub Action (also usable for SARIF upload to code scanning):

```yaml
- uses: Jani-shiv/dockwall@v0.3.0
  with:
    compose-file: docker-compose.yml
    fail-on: high        # critical | high | medium | never
```

### SARIF output

`dockwall scan --sarif` and `dockwall check --sarif` emit SARIF
2.1.0 with DW-001…DW-014 rule metadata; CRITICAL/HIGH map to
`error`, MEDIUM to `warning`, LOW/INFO to `note`. `check` results
carry real compose-file locations for GitHub code scanning; `scan`
results use a `dockwall://host` pseudo-artifact with the finding
details in properties, since a live host has no source file.

### `dockwall watch` — alert on NEW exposure only

```bash
dockwall watch --interval 300 --webhook https://example.com/hook
dockwall watch --once --webhook https://example.com/hook   # cron mode
```

Watch remembers the current critical/high findings in a state file
(default `~/.local/state/dockwall/state.json`, override with
`--state`) and alerts only when something new appears; a finding
that disappears is forgotten, so if it returns it alerts again. The
webhook receives the new findings as JSON; if the webhook call
fails, the state is not advanced, so the next check retries the
alert instead of losing it. `--once` exits `1` when something new
appeared, `0` when nothing is new, `2` when Docker cannot be
verified. The first run reports the current findings as the initial
baseline.

Cron example (every 15 minutes):

```cron
*/15 * * * * /usr/local/bin/dockwall watch --once --webhook https://example.com/hook
```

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

- **Read-only by default.** `scan`, `check` and `watch` change
  nothing on your machine. `fix` and `guard` are dry-runs unless you
  pass `--apply`; `fix` then writes a timestamped backup first, and
  `guard` snapshots the firewall chain before touching it.
- **Local.** No telemetry, no external port scanning of your server,
  no credential testing. Everything is read from `docker`, `ss`,
  `ufw`, `iptables` and `daemon.json` on the host itself. The only
  outbound call DockWall ever makes is the webhook *you* configure
  for `watch` alerts.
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

- **v0.2** *(shipped)* — `dockwall fix` (dry-run diff → backup +
  confirm), static `dockwall check` preflight for CI, SARIF +
  GitHub Action, demo GIF, `dockwall watch` alerts on new exposure
- **v0.3** *(shipped)* — `dockwall guard` DOCKER-USER allowlist
  generator with snapshot/undo, HTML report, shell completions,
  Homebrew formula
- **v0.4** — daemon default-bind generator, hardening section
  (log rotation, limits, healthchecks)

## Companion tool

[Localhost Atlas](https://github.com/Jani-shiv/localhost-atlas) shows
what runs on your machine. **DockWall shows what's dangerously open.**

## License

MIT — see [LICENSE](LICENSE).
