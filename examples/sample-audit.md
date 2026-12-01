# Tenant Hygiene & Blast-Radius Audit: Contoso MSP Lab Tenant

| Severity | Count |
| --- | ---: |
| CRITICAL | 4 |
| HIGH | 6 |
| MEDIUM | 3 |
| LOW | 0 |

## Findings

### [CRITICAL] App 'Legacy-Sync-Daemon' holds high-risk scope 'Directory.ReadWrite.All'
- **ID:** `APP-SCOPE-app-legacy-sync-Directory.ReadWrite.All`
- **Category:** Over-Privileged Graph Scope
- **Entity:** `Legacy-Sync-Daemon` (`APP` / `app-legacy-sync`)
- **Description:** Allows full read/write access to directory objects, groups, and role-assignable groups.
- **Remediation:** Review 'Legacy-Sync-Daemon' (a1b2c3d4-0001-0001-0001-000000000001) and scope down 'Directory.ReadWrite.All' to least-privilege resource-specific or read-only permissions.

### [CRITICAL] App 'Legacy-Sync-Daemon' holds high-risk scope 'RoleManagement.ReadWrite.Directory'
- **ID:** `APP-SCOPE-app-legacy-sync-RoleManagement.ReadWrite.Directory`
- **Category:** Over-Privileged Graph Scope
- **Entity:** `Legacy-Sync-Daemon` (`APP` / `app-legacy-sync`)
- **Description:** Allows assigning/removing any Entra ID directory role, including Global Administrator.
- **Remediation:** Review 'Legacy-Sync-Daemon' (a1b2c3d4-0001-0001-0001-000000000001) and scope down 'RoleManagement.ReadWrite.Directory' to least-privilege resource-specific or read-only permissions.

### [CRITICAL] Guest account 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' holds privileged roles or app ownership
- **ID:** `GUEST-PRIV-usr-guest-vendor`
- **Category:** Privileged Guest Account
- **Entity:** `guest.vendor@partner-it.example#EXT#@contoso-msp.com` (`USER` / `usr-guest-vendor`)
- **Description:** External B2B guest 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' has roles ['Privileged Role Administrator'] and owns 0 app(s).
- **Remediation:** Remove 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' from all privileged groups/roles and transfer app ownership to an internal break-glass or service account.

### [CRITICAL] Shadow admin path: 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' (Guest) -> 'Global Administrator' in 5 hops
- **ID:** `SHADOW-ADMIN-usr-guest-vendor-Global_Administrator`
- **Category:** Shadow Admin Path
- **Entity:** `guest.vendor@partner-it.example#EXT#@contoso-msp.com` (`USER` / `usr-guest-vendor`)
- **Description:** Indirect escalation path discovered: guest.vendor@partner-it.example#EXT#@contoso-msp.com -> [MEMBER_OF] Vendor-Collab-Access -> [MEMBER_OF] Tier1-Helpdesk -> [MEMBER_OF] Privileged-Support-Group -> [HAS_ROLE] Privileged Role Administrator -> [CAN_ESCALATE_TO] Global Administrator
- **Remediation:** Break the escalation chain by removing nested group membership, removing app ownership, or scoping down Graph permissions.

### [HIGH] Secret 'hr-portal-client-secret' on 'HR-Portal-SSO' expires in 19 days
- **ID:** `APP-CRED-SOON-app-hr-sso-cred-hr-secret`
- **Category:** Expiring App Credential
- **Entity:** `HR-Portal-SSO` (`APP` / `app-hr-sso`)
- **Description:** Credential expires on 2026-12-21 (within 30 days). Unrotated secrets can cause MSP integration outages.
- **Remediation:** Rotate secret 'hr-portal-client-secret' for 'HR-Portal-SSO' and update dependent automation/Key Vault secrets.

### [HIGH] Secret 'prod-sync-secret-2025' on 'Legacy-Sync-Daemon' expires in 11 days
- **ID:** `APP-CRED-SOON-app-legacy-sync-cred-sync-expiring`
- **Category:** Expiring App Credential
- **Entity:** `Legacy-Sync-Daemon` (`APP` / `app-legacy-sync`)
- **Description:** Credential expires on 2026-12-13 (within 30 days). Unrotated secrets can cause MSP integration outages.
- **Remediation:** Rotate secret 'prod-sync-secret-2025' for 'Legacy-Sync-Daemon' and update dependent automation/Key Vault secrets.

### [HIGH] App 'M365-Backup-Agent' holds high-risk scope 'Files.ReadWrite.All'
- **ID:** `APP-SCOPE-app-backup-Files.ReadWrite.All`
- **Category:** Over-Privileged Graph Scope
- **Entity:** `M365-Backup-Agent` (`APP` / `app-backup`)
- **Description:** Allows reading and modifying all OneDrive and SharePoint files across the tenant.
- **Remediation:** Review 'M365-Backup-Agent' (a1b2c3d4-0002-0002-0002-000000000002) and scope down 'Files.ReadWrite.All' to least-privilege resource-specific or read-only permissions.

### [HIGH] App 'M365-Backup-Agent' holds high-risk scope 'Mail.ReadWrite'
- **ID:** `APP-SCOPE-app-backup-Mail.ReadWrite`
- **Category:** Over-Privileged Graph Scope
- **Entity:** `M365-Backup-Agent` (`APP` / `app-backup`)
- **Description:** Allows reading and modifying all user mailboxes across the tenant (BEC / exfiltration risk).
- **Remediation:** Review 'M365-Backup-Agent' (a1b2c3d4-0002-0002-0002-000000000002) and scope down 'Mail.ReadWrite' to least-privilege resource-specific or read-only permissions.

### [HIGH] Shadow admin path: 'bob.ops@contoso-msp.com' (Member) -> 'Global Administrator' in 3 hops
- **ID:** `SHADOW-ADMIN-usr-bob-Global_Administrator`
- **Category:** Shadow Admin Path
- **Entity:** `bob.ops@contoso-msp.com` (`USER` / `usr-bob`)
- **Description:** Indirect escalation path discovered: bob.ops@contoso-msp.com -> [OWNS] Legacy-Sync-Daemon -> [HAS_SCOPE] RoleManagement.ReadWrite.Directory -> [CAN_GRANT_ROLE] Global Administrator
- **Remediation:** Break the escalation chain by removing nested group membership, removing app ownership, or scoping down Graph permissions.

### [HIGH] Shadow admin path: 'dave.helpdesk@contoso-msp.com' (Member) -> 'Global Administrator' in 4 hops
- **ID:** `SHADOW-ADMIN-usr-dave-Global_Administrator`
- **Category:** Shadow Admin Path
- **Entity:** `dave.helpdesk@contoso-msp.com` (`USER` / `usr-dave`)
- **Description:** Indirect escalation path discovered: dave.helpdesk@contoso-msp.com -> [MEMBER_OF] Tier1-Helpdesk -> [MEMBER_OF] Privileged-Support-Group -> [HAS_ROLE] Privileged Role Administrator -> [CAN_ESCALATE_TO] Global Administrator
- **Remediation:** Break the escalation chain by removing nested group membership, removing app ownership, or scoping down Graph permissions.

### [MEDIUM] Expired Secret 'legacy-sync-secret-old' on 'Legacy-Sync-Daemon'
- **ID:** `APP-CRED-EXP-app-legacy-sync-cred-sync-expired`
- **Category:** Expired App Credential
- **Entity:** `Legacy-Sync-Daemon` (`APP` / `app-legacy-sync`)
- **Description:** Credential 'legacy-sync-secret-old' expired on 2026-10-17 (46 days ago). Stale credentials clutter rotation hygiene.
- **Remediation:** Remove expired secret 'legacy-sync-secret-old' from App 'Legacy-Sync-Daemon' and verify active secret rotation.

### [MEDIUM] Stale guest account 'guest.auditor@external-cpa.example#EXT#@contoso-msp.com'
- **ID:** `GUEST-STALE-usr-guest-auditor`
- **Category:** Stale Guest Account
- **Entity:** `guest.auditor@external-cpa.example#EXT#@contoso-msp.com` (`USER` / `usr-guest-auditor`)
- **Description:** External guest 'External CPA Auditor' (guest.auditor@external-cpa.example#EXT#@contoso-msp.com) has not signed in for 150 days.
- **Remediation:** Disable or remove guest account 'guest.auditor@external-cpa.example#EXT#@contoso-msp.com' if external collaboration has ended.

### [MEDIUM] Stale guest account 'guest.vendor@partner-it.example#EXT#@contoso-msp.com'
- **ID:** `GUEST-STALE-usr-guest-vendor`
- **Category:** Stale Guest Account
- **Entity:** `guest.vendor@partner-it.example#EXT#@contoso-msp.com` (`USER` / `usr-guest-vendor`)
- **Description:** External guest 'External Vendor (Partner IT)' (guest.vendor@partner-it.example#EXT#@contoso-msp.com) has not signed in for 120 days.
- **Remediation:** Disable or remove guest account 'guest.vendor@partner-it.example#EXT#@contoso-msp.com' if external collaboration has ended.
