# Security Policy

DockWall is a security tool, so its own behaviour matters:

- It is **read-only**: scanning never modifies containers, firewall
  rules, or files.
- It runs **locally** and sends nothing anywhere: no telemetry, no
  external scanning, no credential testing.
- It **never prints or stores secret values**. Credential checks
  classify env values in memory (empty / known-default / set) and
  discard them; reports contain key names only.

## Reporting a vulnerability

If you find a way DockWall can leak a secret, misreport exposure as
safe, or be tricked by crafted container metadata (names, labels,
image strings), please open a GitHub issue with a minimal
reproduction — or, for anything sensitive, contact the maintainer
privately first via GitHub. Please do not include real credentials
or production host details in reports.
