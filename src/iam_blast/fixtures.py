"""Realistic multi-tier Entra ID / M365 sample tenant generator."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from iam_blast.models import (
    AppCredential,
    DelegatedGrant,
    DirectoryRole,
    Group,
    Mailbox,
    ServicePrincipal,
    SharePointSite,
    TenantExport,
    User,
)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_sample_tenant(reference_time: datetime | None = None) -> TenantExport:
    """Generate a realistic multi-tier Entra ID / M365 tenant export for testing and demos."""
    now = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)

    users = [
        User(
            id="usr-alice",
            upn="alice.admin@contoso-msp.com",
            display_name="Alice Vance (Global Admin)",
            user_type="Member",
            account_enabled=True,
            mfa_registered=True,
            last_sign_in=_iso(now - timedelta(hours=3)),
            department="Security",
            job_title="Principal Cloud Architect",
        ),
        User(
            id="usr-bob",
            upn="bob.ops@contoso-msp.com",
            display_name="Bob Mercer",
            user_type="Member",
            account_enabled=True,
            mfa_registered=True,
            last_sign_in=_iso(now - timedelta(days=1)),
            department="IT Operations",
            job_title="Systems Engineer",
            delegated_grants=[
                DelegatedGrant(
                    app_id="00000003-0000-0000-c000-000000000000",
                    app_name="PnP Management Shell",
                    scopes=["Directory.AccessAsUser.All", "Sites.FullControl.All"],
                    consent_type="Principal",
                )
            ],
        ),
        User(
            id="usr-carol",
            upn="carol.hr@contoso-msp.com",
            display_name="Carol Chen",
            user_type="Member",
            account_enabled=True,
            mfa_registered=True,
            last_sign_in=_iso(now - timedelta(days=2)),
            department="Human Resources",
            job_title="HR Director",
            delegated_grants=[
                DelegatedGrant(
                    app_id="11111111-2222-3333-4444-555555555555",
                    app_name="Workday Connector",
                    scopes=["User.Read", "Mail.Read"],
                    consent_type="Principal",
                )
            ],
        ),
        User(
            id="usr-dave",
            upn="dave.helpdesk@contoso-msp.com",
            display_name="Dave Patel",
            user_type="Member",
            account_enabled=True,
            mfa_registered=False,
            last_sign_in=_iso(now - timedelta(days=5)),
            department="Service Desk",
            job_title="Tier 1 Support Analyst",
        ),
        User(
            id="usr-guest-vendor",
            upn="guest.vendor@partner-it.example#EXT#@contoso-msp.com",
            display_name="External Vendor (Partner IT)",
            user_type="Guest",
            account_enabled=True,
            mfa_registered=False,
            last_sign_in=_iso(now - timedelta(days=120)),
            department="External",
            job_title="Contractor",
        ),
        User(
            id="usr-guest-auditor",
            upn="guest.auditor@external-cpa.example#EXT#@contoso-msp.com",
            display_name="External CPA Auditor",
            user_type="Guest",
            account_enabled=True,
            mfa_registered=True,
            last_sign_in=_iso(now - timedelta(days=150)),
            department="External",
            job_title="Compliance Auditor",
        ),
    ]

    groups = [
        Group(
            id="grp-all-staff",
            display_name="All-Staff",
            is_role_assignable=False,
            security_enabled=True,
            members=["usr-alice", "usr-bob", "usr-carol", "usr-dave"],
        ),
        Group(
            id="grp-vendor-collab",
            display_name="Vendor-Collab-Access",
            is_role_assignable=False,
            security_enabled=True,
            members=["usr-guest-vendor"],
        ),
        Group(
            id="grp-tier1-helpdesk",
            display_name="Tier1-Helpdesk",
            is_role_assignable=False,
            security_enabled=True,
            members=["usr-dave", "grp-vendor-collab"],
        ),
        Group(
            id="grp-priv-support",
            display_name="Privileged-Support-Group",
            is_role_assignable=True,
            security_enabled=True,
            members=["grp-tier1-helpdesk"],
        ),
    ]

    roles = [
        DirectoryRole(
            id="role-ga",
            display_name="Global Administrator",
            is_privileged=True,
            assigned_principals=["usr-alice"],
        ),
        DirectoryRole(
            id="role-pra",
            display_name="Privileged Role Administrator",
            is_privileged=True,
            assigned_principals=["grp-priv-support"],
        ),
        DirectoryRole(
            id="role-exo",
            display_name="Exchange Administrator",
            is_privileged=True,
            assigned_principals=["app-backup"],
        ),
        DirectoryRole(
            id="role-sec-reader",
            display_name="Security Reader",
            is_privileged=False,
            assigned_principals=["usr-dave"],
        ),
    ]

    apps = [
        ServicePrincipal(
            id="app-legacy-sync",
            app_id="a1b2c3d4-0001-0001-0001-000000000001",
            display_name="Legacy-Sync-Daemon",
            owners=["usr-bob"],
            graph_permissions=["RoleManagement.ReadWrite.Directory", "Directory.ReadWrite.All"],
            credentials=[
                AppCredential(
                    id="cred-sync-expiring",
                    cred_type="Secret",
                    display_name="prod-sync-secret-2025",
                    created_at=_iso(now - timedelta(days=353)),
                    expires_at=_iso(now + timedelta(days=12)),
                ),
                AppCredential(
                    id="cred-sync-expired",
                    cred_type="Secret",
                    display_name="legacy-sync-secret-old",
                    created_at=_iso(now - timedelta(days=410)),
                    expires_at=_iso(now - timedelta(days=45)),
                ),
            ],
        ),
        ServicePrincipal(
            id="app-backup",
            app_id="a1b2c3d4-0002-0002-0002-000000000002",
            display_name="M365-Backup-Agent",
            owners=["usr-alice"],
            graph_permissions=["Mail.ReadWrite", "Files.ReadWrite.All"],
            credentials=[
                AppCredential(
                    id="cred-backup-cert",
                    cred_type="Certificate",
                    display_name="backup-vault-cert",
                    created_at=_iso(now - timedelta(days=185)),
                    expires_at=_iso(now + timedelta(days=180)),
                )
            ],
        ),
        ServicePrincipal(
            id="app-hr-sso",
            app_id="a1b2c3d4-0003-0003-0003-000000000003",
            display_name="HR-Portal-SSO",
            owners=["usr-carol"],
            graph_permissions=["User.Read"],
            credentials=[
                AppCredential(
                    id="cred-hr-secret",
                    cred_type="Secret",
                    display_name="hr-portal-client-secret",
                    created_at=_iso(now - timedelta(days=345)),
                    expires_at=_iso(now + timedelta(days=20)),
                )
            ],
        ),
    ]

    mailboxes = [
        Mailbox(
            id="mbx-bob",
            address="bob.ops@contoso-msp.com",
            display_name="Bob Mercer",
            owner_id="usr-bob",
            mailbox_type="UserMailbox",
        ),
        Mailbox(
            id="mbx-carol",
            address="carol.hr@contoso-msp.com",
            display_name="Carol Chen",
            owner_id="usr-carol",
            mailbox_type="UserMailbox",
        ),
        Mailbox(
            id="mbx-hr-shared",
            address="hr-inbox@contoso-msp.com",
            display_name="HR Shared Inbox",
            owner_id="usr-alice",
            mailbox_type="SharedMailbox",
            delegates=["usr-carol"],
        ),
    ]

    sharepoint_sites = [
        SharePointSite(
            id="spo-hr",
            title="HR Policies & Onboarding",
            url="https://contosomsp.sharepoint.com/sites/hr-policies",
            owners=["usr-carol"],
        ),
        SharePointSite(
            id="spo-it",
            title="IT Runbooks & Secrets",
            url="https://contosomsp.sharepoint.com/sites/it-runbooks",
            owners=["usr-bob", "usr-alice"],
        ),
    ]

    return TenantExport(
        tenant_id="11111111-aaaa-bbbb-cccc-222222222222",
        tenant_name="Contoso MSP Lab Tenant",
        primary_domain="contoso-msp.com",
        exported_at=_iso(now),
        users=users,
        groups=groups,
        roles=roles,
        apps=apps,
        mailboxes=mailboxes,
        sharepoint_sites=sharepoint_sites,
    )
