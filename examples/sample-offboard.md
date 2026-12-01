# Offboarding Blast-Radius Checklist: `bob.ops@contoso-msp.com`

- **Tenant:** Contoso MSP Lab Tenant
- **Display Name:** Bob Mercer
- **User Type:** Member
- **Account Enabled:** True
- **MFA Registered:** True
- **Last Sign-In:** 2026-11-30T19:43:41Z
- **Department / Title:** IT Operations / Systems Engineer

## Blast-Radius Summary

- **Direct Roles:** 0
- **Inherited Roles:** 0
- **Group Memberships:** 1 direct, 0 transitive
- **Owned App Registrations (CRITICAL):** 1
- **Delegated OAuth Grants:** 1
- **Mailboxes (Owner/Delegate):** 1
- **SharePoint Sites Owned:** 1

## Privilege Escalation Paths Detected

- **Global Administrator** (3 hops): `bob.ops@contoso-msp.com -> [OWNS] Legacy-Sync-Daemon -> [HAS_SCOPE] RoleManagement.ReadWrite.Directory -> [CAN_GRANT_ROLE] Global Administrator`
- **Privileged Role Administrator** (3 hops): `bob.ops@contoso-msp.com -> [OWNS] Legacy-Sync-Daemon -> [HAS_SCOPE] RoleManagement.ReadWrite.Directory -> [CAN_GRANT_ROLE] Privileged Role Administrator`

## Prioritized Action Checklist

- [ ] **[P0] Session & MFA Revocation:** Disable account and revoke all active refresh tokens for bob.ops@contoso-msp.com
  - *Details:* Account enabled: True | MFA registered: True | User type: Member
  - *Command:* `Revoke-MgUserSignInSession -UserId 'bob.ops@contoso-msp.com'`
- [ ] **[P0] Owned App Registration (CRITICAL):** Remove 'bob.ops@contoso-msp.com' as owner of App 'Legacy-Sync-Daemon' & rotate secrets/certs
  - *Details:* App ID: a1b2c3d4-0001-0001-0001-000000000001 | Credentials: 2 | Graph Scopes: RoleManagement.ReadWrite.Directory, Directory.ReadWrite.All
  - *Command:* `Remove-MgApplicationOwnerByRef -ApplicationId 'app-legacy-sync' -DirectoryObjectId 'usr-bob'`
- [ ] **[P1] Group Membership:** Remove from security group 'All-Staff'
  - *Details:* Group ID: grp-all-staff
  - *Command:* `Remove-MgGroupMemberByRef -GroupId 'grp-all-staff' -DirectoryObjectId 'usr-bob'`
- [ ] **[P2] Delegated OAuth Grant:** Revoke OAuth2 consent for 'PnP Management Shell'
  - *Details:* Consent: Principal | Scopes: Directory.AccessAsUser.All, Sites.FullControl.All
- [ ] **[P2] Exchange Mailbox:** Convert/archive or remove Owner access on 'bob.ops@contoso-msp.com' (UserMailbox)
  - *Details:* Display Name: Bob Mercer
- [ ] **[P2] SharePoint Site Ownership:** Reassign Site Collection Admin on 'IT Runbooks & Secrets'
  - *Details:* URL: https://contosomsp.sharepoint.com/sites/it-runbooks
- [ ] **[P3] MFA Cleanup:** Remove registered MFA authentication methods for 'bob.ops@contoso-msp.com'
  - *Details:* Prevents stale phone/authenticator bindings if account is temporarily retained.
