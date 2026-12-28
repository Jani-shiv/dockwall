# Contributing to DockWall

Thanks for helping make Docker hosts less accidentally public.

## Ground rules

- **Zero dependencies.** Python standard library only, 3.9+.
- **Read-only by default.** Scan must never change the host. Any
  future fix path is dry-run first, with backup and confirmation.
- **Never print secrets.** Credential logic may classify a value
  (empty / known-default / set) but must discard it immediately;
  reports contain env key names only.
- **Honest degradation.** If a check cannot run (no sudo, no UFW,
  nftables backend, Docker Desktop…), say so in skipped checks.
  Never guess a verdict.

## Development

```bash
git clone https://github.com/Jani-shiv/dockwall
cd dockwall
pip install -e .
python -m unittest discover -s tests -v
```

Tests use fixtures and a fake `docker`/`ufw`/`ss` in
`tests/fixtures/fakebin`, so they run anywhere — no Docker daemon
needed. New parsers and rules need fixture tests; new catalogue
services need an image pattern, container ports, and an auth-default
note with a source.

## Rule IDs

Rule IDs (DW-001…) are stable API: JSON consumers and allowlists
depend on them. Add new IDs; never renumber existing ones.
