# Security Policy — iam-blast

## What needs protecting

`iam-blast` ingests Entra ID / Microsoft 365 and Active Directory identity exports into an in-memory directed graph (with optional SQLite cache) to uncover shadow admin paths, offboarding gaps, and tenant hygiene risks.

- **Assets at risk:** Tenant user/group/role inventories, privilege-escalation paths, service principal assignments, and SQLite cache files.
- **Threat actors & vectors:** Maliciously crafted or malformed identity export JSON causing graph traversal loops (DoS) or SQL injection in the cache; accidental exposure of sensitive tenant topology in exported reports; compromised CI/CD.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Visited-set cycle protection (`graph.py`) | Graph traversal tracks visited nodes to prevent infinite loops on cyclic group/role memberships. | OWASP A05 (DoS Prevention) |
| Parameterized SQLite cache operations | Uses parameterized queries when persisting or querying cached identity graphs. | OWASP A03 (Injection) |
| Zero external runtime dependencies | Built entirely on Python 3.11+ standard library (`sqlite3`, `json`, `argparse`). | OWASP A06, SLSA |
| Read-only analysis | Never modifies live Entra ID, M365, or Active Directory objects. | CIS Least Privilege |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`iam-blast` operates on exported identity snapshots and requires no live tenant credentials or OAuth tokens. Treat exported tenant JSON files and generated blast-radius reports as confidential (they map privileged attack paths).

## Known limits

- Analysis accuracy depends entirely on the completeness and freshness of the supplied Entra ID / AD export.
- Optional SQLite cache and exported reports are not encrypted at rest.
- Does not enforce offboarding actions directly; outputs checklists for operator execution.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/iam-blast/security/advisories/new
