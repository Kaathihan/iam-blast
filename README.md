# `iam-blast` — IAM & Tenant Blast-Radius Graph Explorer

[![CI](https://github.com/Kaathihan/iam-blast/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/iam-blast/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/iam-blast/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/iam-blast/actions/workflows/codeql.yml)

`iam-blast` is a zero-dependency, open-source Python CLI tool built for Managed Service Providers (MSPs) to model, audit, and untangle identity & permission blast radius across **Entra ID / Microsoft 365** and **Active Directory** exports.

It builds an in-memory directed identity graph backed by an optional **SQLite** cache (`sqlite3`) to uncover shadow admin paths, generate prioritized user offboarding checklists, and flag tenant hygiene risks.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="iam-blast terminal preview" src="assets/hero-light.svg" width="880">
</picture>

---

## Architecture & Blast-Radius Graph Model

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

---

## Installation

Requires **Python >= 3.11** (uses Python standard library only; `pytest` for tests).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

---

## Quickstart

### 1. Generate a Sample Multi-Tier Tenant Export

```bash
iam-blast init-sample --out tenant.json
```

### 2. Find Shortest Privilege Escalation Path (`path`)

```bash
iam-blast path \
  --input tenant.json \
  --from "guest.vendor@partner-it.example#EXT#@contoso-msp.com" \
  --to "Global Administrator"
```

**Sample Escalation Path Output:**

```text
Escalation Path Found (5 hops): guest.vendor@partner-it.example#EXT#@contoso-msp.com -> Global Administrator
------------------------------------------------------------------------
  [1] (USER) guest.vendor@partner-it.example#EXT#@contoso-msp.com --[MEMBER_OF]--> (GROUP) Vendor-Collab-Access
      Why: User 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' is a member of group 'Vendor-Collab-Access'
  [2] (GROUP) Vendor-Collab-Access --[MEMBER_OF]--> (GROUP) Tier1-Helpdesk
      Why: Group 'Vendor-Collab-Access' is a member of group 'Tier1-Helpdesk'
  [3] (GROUP) Tier1-Helpdesk --[MEMBER_OF]--> (GROUP) Privileged-Support-Group
      Why: Group 'Tier1-Helpdesk' is a member of group 'Privileged-Support-Group'
  [4] (GROUP) Privileged-Support-Group --[HAS_ROLE]--> (ROLE) Privileged Role Administrator
      Why: Group 'Privileged-Support-Group' is assigned directory role 'Privileged Role Administrator'
  [5] (ROLE) Privileged Role Administrator --[CAN_ESCALATE_TO]--> (ROLE) Global Administrator
      Why: Privileged Role Administrator can manage all directory role assignments including Global Administrator
```

### 3. Generate a Prioritized MSP Offboarding Checklist (`offboard`)

```bash
iam-blast offboard \
  --input tenant.json \
  --user "bob.ops@contoso-msp.com" \
  --md offboard.md
```

**Sample Offboarding Checklist Output (`offboard.md`):**

```markdown
# Offboarding Blast-Radius Checklist: `bob.ops@contoso-msp.com`

- **Tenant:** Contoso MSP Lab Tenant
- **Display Name:** Bob Mercer
- **User Type:** Member
- **Account Enabled:** True
- **MFA Registered:** True

## Prioritized Action Checklist

- [ ] **[P0] Session & MFA Revocation:** Disable account and revoke all active refresh tokens for bob.ops@contoso-msp.com
  - *Details:* Account enabled: True | MFA registered: True | User type: Member
  - *Command:* `Revoke-MgUserSignInSession -UserId 'bob.ops@contoso-msp.com'`
- [ ] **[P0] Owned App Registration (CRITICAL):** Remove 'bob.ops@contoso-msp.com' as owner of App 'Legacy-Sync-Daemon' & rotate secrets/certs
  - *Details:* App ID: a1b2c3d4-0001-0001-0001-000000000001 | Credentials: 2 | Graph Scopes: RoleManagement.ReadWrite.Directory, Directory.ReadWrite.All
  - *Command:* `Remove-MgApplicationOwnerByRef -ApplicationId 'app-legacy-sync' -DirectoryObjectId 'usr-bob'`
- [ ] **[P1] Group Membership:** Remove from security group 'All-Staff'
- [ ] **[P2] Delegated OAuth Grant:** Revoke OAuth2 consent for 'PnP Management Shell'
- [ ] **[P2] Exchange Mailbox:** Convert/archive or remove Owner access on 'bob.ops@contoso-msp.com' (UserMailbox)
- [ ] **[P2] SharePoint Site Ownership:** Reassign Site Collection Admin on 'IT Runbooks & Secrets'
- [ ] **[P3] MFA Cleanup:** Remove registered MFA authentication methods for 'bob.ops@contoso-msp.com'
```

### 4. Run Tenant Hygiene & Shadow-Admin Audit (`audit`)

```bash
iam-blast audit --input tenant.json --md audit.md --json audit.json
```

Flags:
- Over-privileged Graph API scopes (`RoleManagement.ReadWrite.Directory`, `Directory.ReadWrite.All`, `Mail.ReadWrite`, `Files.ReadWrite.All`, etc.)
- App secrets & certificates expiring within 30 days or already expired
- Stale (>90 days) and privileged guest accounts
- Indirect shadow admin escalation paths

---

## Field Use Cases

### 1. Uncovering Indirect Shadow-Admin Paths from Guest Accounts
- **Scenario:** During a quarterly tenant security review, SecOps needs to verify whether external B2B guest accounts can reach `Global Administrator` through nested security groups or app ownership.
- **Command:** `iam-blast path --input tenant.json --from "guest.vendor@partner-it.example#EXT#@contoso-msp.com" --to "Global Administrator"`
- **Outcome:** Traverses the in-memory identity graph and prints the exact hop-by-hop escalation chain (`MEMBER_OF` -> `HAS_ROLE` -> `CAN_ESCALATE_TO`) so the nested group can be remediated.

### 2. High-Urgency Employee Offboarding Blast-Radius Checklist
- **Scenario:** A senior systems engineer with app registrations, SharePoint admin rights, and delegated OAuth grants is leaving immediately, and the helpdesk needs a prioritized execution order.
- **Command:** `iam-blast offboard --input tenant.json --user "bob.ops@contoso-msp.com" --md offboard.md`
- **Outcome:** Produces a P0–P3 Markdown checklist (`offboard.md`) with copy-pasteable Microsoft Graph PowerShell commands, prioritizing session revocation and owned app secret rotation first.

### 3. Multi-Tenant Hygiene & Expiring App Credential Audit
- **Scenario:** An MSP onboarding a new client tenant wants an offline baseline of over-privileged Graph API permissions and expiring application secrets.
- **Command:** `iam-blast audit --input tenant.json --md audit.md --json audit.json`
- **Outcome:** Flags dangerous scopes like `RoleManagement.ReadWrite.Directory`, secrets expiring within 30 days, stale guest accounts (>90 days), and indirect escalation paths.

---

## Runnable Examples

End-to-end runnable scripts and sample outputs are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — Bash demo script (initializes a sample tenant, runs an audit, and generates an offboarding checklist in a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent
- [`examples/sample-audit.md`](examples/sample-audit.md) — Real generated Markdown tenant hygiene & shadow-admin audit report
- [`examples/sample-offboard.md`](examples/sample-offboard.md) — Real generated Markdown offboarding blast-radius checklist

```bash
./examples/demo.sh
```

---

## Running Tests

```bash
.venv/bin/pytest -v
```

---

## License

MIT

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
