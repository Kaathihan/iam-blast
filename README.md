# iam-blast

[![CI](https://github.com/Kaathihan/iam-blast/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/iam-blast/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/iam-blast/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/iam-blast/actions/workflows/codeql.yml)

Zero-dependency Python 3.11+ CLI for modeling identity and permission blast radius from Entra ID / Microsoft 365 and Active Directory exports.

Builds an in-memory directed graph (with an optional SQLite cache) to trace indirect privilege escalation paths, generate prioritized P0-P3 user offboarding checklists with Graph PowerShell commands, and audit tenant hygiene.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="iam-blast terminal preview" src="assets/hero-light.svg" width="880">
</picture>

## Graph Model

```mermaid
flowchart LR
    Guest["USER (Guest): guest.vendor"] -->|MEMBER_OF| G1["GROUP: Vendor-Collab-Access"]
    G1 -->|MEMBER_OF| G2["GROUP: Tier1-Helpdesk"]
    G2 -->|MEMBER_OF| G3["GROUP: Privileged-Support-Group"]
    G3 -->|HAS_ROLE| PRA["ROLE: Privileged Role Administrator"]
    PRA -->|CAN_ESCALATE_TO| GA["ROLE: Global Administrator"]

    Bob["USER (Member): bob.ops"] -->|OWNS| App["APP: Legacy-Sync-Daemon"]
    App -->|HAS_SCOPE| Scope["GRAPH_PERMISSION: RoleManagement.ReadWrite.Directory"]
    Scope -->|CAN_GRANT_ROLE| GA
```

## Install

Requires Python >= 3.11 (stdlib only; `pytest` for tests).

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -e .
```

## Usage

Generate a sample tenant export and find the shortest privilege escalation path:

```bash
iam-blast init-sample --out tenant.json
iam-blast path \
  --input tenant.json \
  --from "guest.vendor@partner-it.example#EXT#@contoso-msp.com" \
  --to "Global Administrator"
```

Generate a prioritized offboarding checklist (`P0` session/app revocation through `P3` MFA cleanup):

```bash
iam-blast offboard --input tenant.json --user "bob.ops@contoso-msp.com" --md offboard.md
```

Run a tenant hygiene and shadow-admin audit (flags over-privileged Graph scopes, app secrets/certs expiring within 30 days or expired, stale >90 day and privileged guests, and indirect escalation paths):

```bash
iam-blast audit --input tenant.json --md audit.md --json audit.json
```

## Examples

- [`examples/demo.sh`](examples/demo.sh) (Bash demo into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) (PowerShell equivalent)
- [`examples/sample-audit.md`](examples/sample-audit.md) (generated audit report)
- [`examples/sample-offboard.md`](examples/sample-offboard.md) (generated offboarding checklist)

```bash
./examples/demo.sh
```

## Tests & Security

```bash
.venv/bin/pytest -q
```

13 tests. MIT licensed. See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
