"""Security hygiene auditor and MSP offboarding blast-radius analyzer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from iam_blast.graph import IdentityGraph
from iam_blast.models import (
    AuditFinding,
    EscalationPath,
    OffboardItem,
    OffboardReport,
    TenantExport,
    User,
)

OVERPRIVILEGED_SCOPES: dict[str, tuple[str, str]] = {
    "RoleManagement.ReadWrite.Directory": (
        "CRITICAL",
        "Allows assigning/removing any Entra ID directory role, including Global Administrator.",
    ),
    "Directory.ReadWrite.All": (
        "CRITICAL",
        "Allows full read/write access to directory objects, groups, and role-assignable groups.",
    ),
    "Application.ReadWrite.All": (
        "HIGH",
        "Allows adding credentials to any App Registration / Service Principal in the tenant.",
    ),
    "Mail.ReadWrite": (
        "HIGH",
        "Allows reading and modifying all user mailboxes across the tenant (BEC / exfiltration risk).",
    ),
    "Files.ReadWrite.All": (
        "HIGH",
        "Allows reading and modifying all OneDrive and SharePoint files across the tenant.",
    ),
    "Sites.FullControl.All": (
        "HIGH",
        "Allows full administrative control over all SharePoint site collections.",
    ),
}

PRIVILEGED_TARGET_ROLES = ("Global Administrator", "Privileged Role Administrator")
STALE_GUEST_DAYS = 90
EXPIRING_CRED_DAYS = 30


def parse_iso_dt(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def audit_tenant(
    tenant: TenantExport,
    graph: IdentityGraph | None = None,
    as_of: datetime | None = None,
) -> list[AuditFinding]:
    """Run all hygiene and blast-radius checks against a tenant export."""
    if graph is None:
        graph = IdentityGraph.from_tenant(tenant)
    ref_time = as_of or datetime.now(timezone.utc)

    findings: list[AuditFinding] = []
    findings.extend(_check_overprivileged_apps(tenant))
    findings.extend(_check_app_credentials(tenant, ref_time))
    findings.extend(_check_guests_and_shadow_admins(tenant, graph, ref_time))

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.finding_id))
    return findings


def _check_overprivileged_apps(tenant: TenantExport) -> list[AuditFinding]:
    results: list[AuditFinding] = []
    for app in tenant.apps:
        for scope in app.graph_permissions:
            if scope in OVERPRIVILEGED_SCOPES:
                severity, rationale = OVERPRIVILEGED_SCOPES[scope]
                results.append(
                    AuditFinding(
                        finding_id=f"APP-SCOPE-{app.id}-{scope}",
                        category="Over-Privileged Graph Scope",
                        severity=severity,
                        entity_type="APP",
                        entity_id=app.id,
                        entity_name=app.display_name,
                        title=f"App '{app.display_name}' holds high-risk scope '{scope}'",
                        description=rationale,
                        remediation=(
                            f"Review '{app.display_name}' ({app.app_id}) and scope down '{scope}' "
                            "to least-privilege resource-specific or read-only permissions."
                        ),
                        metadata={"app_id": app.app_id, "scope": scope},
                    )
                )
    return results


def _check_app_credentials(tenant: TenantExport, ref_time: datetime) -> list[AuditFinding]:
    results: list[AuditFinding] = []
    soon_cutoff = ref_time + timedelta(days=EXPIRING_CRED_DAYS)

    for app in tenant.apps:
        for cred in app.credentials:
            exp = parse_iso_dt(cred.expires_at)
            if exp is None:
                continue
            days_delta = (exp - ref_time).days
            if exp <= ref_time:
                results.append(
                    AuditFinding(
                        finding_id=f"APP-CRED-EXP-{app.id}-{cred.id}",
                        category="Expired App Credential",
                        severity="MEDIUM",
                        entity_type="APP",
                        entity_id=app.id,
                        entity_name=app.display_name,
                        title=f"Expired {cred.cred_type} '{cred.display_name}' on '{app.display_name}'",
                        description=(
                            f"Credential '{cred.display_name}' expired on {exp.date().isoformat()} "
                            f"({abs(days_delta)} days ago). Stale credentials clutter rotation hygiene."
                        ),
                        remediation=(
                            f"Remove expired {cred.cred_type.lower()} '{cred.display_name}' from "
                            f"App '{app.display_name}' and verify active secret rotation."
                        ),
                        metadata={"app_id": app.app_id, "expires_at": cred.expires_at},
                    )
                )
            elif exp <= soon_cutoff:
                results.append(
                    AuditFinding(
                        finding_id=f"APP-CRED-SOON-{app.id}-{cred.id}",
                        category="Expiring App Credential",
                        severity="HIGH",
                        entity_type="APP",
                        entity_id=app.id,
                        entity_name=app.display_name,
                        title=(
                            f"{cred.cred_type} '{cred.display_name}' on '{app.display_name}' "
                            f"expires in {days_delta} days"
                        ),
                        description=(
                            f"Credential expires on {exp.date().isoformat()} (within {EXPIRING_CRED_DAYS} days). "
                            "Unrotated secrets can cause MSP integration outages."
                        ),
                        remediation=(
                            f"Rotate {cred.cred_type.lower()} '{cred.display_name}' for '{app.display_name}' "
                            "and update dependent automation/Key Vault secrets."
                        ),
                        metadata={"app_id": app.app_id, "expires_at": cred.expires_at, "days_remaining": days_delta},
                    )
                )
    return results


def _check_guests_and_shadow_admins(
    tenant: TenantExport,
    graph: IdentityGraph,
    ref_time: datetime,
) -> list[AuditFinding]:
    results: list[AuditFinding] = []
    stale_cutoff = ref_time - timedelta(days=STALE_GUEST_DAYS)
    role_by_id = tenant.role_by_id()

    # Track direct Global Admins so we can distinguish explicit admins from shadow admins
    direct_ga_ids: set[str] = set()
    for role in tenant.roles:
        if role.display_name == "Global Administrator":
            direct_ga_ids.update(role.assigned_principals)

    for user in tenant.users:
        direct_roles, inherited_roles = graph.get_user_roles(user.id)
        owned_apps = [a for a in tenant.apps if user.id in a.owners]

        # Check stale / privileged guest accounts
        if user.user_type.lower() == "guest":
            last_sign_in = parse_iso_dt(user.last_sign_in)
            is_stale = last_sign_in is None or last_sign_in < stale_cutoff

            if is_stale:
                days_inactive = (ref_time - last_sign_in).days if last_sign_in else None
                results.append(
                    AuditFinding(
                        finding_id=f"GUEST-STALE-{user.id}",
                        category="Stale Guest Account",
                        severity="MEDIUM",
                        entity_type="USER",
                        entity_id=user.id,
                        entity_name=user.upn,
                        title=f"Stale guest account '{user.upn}'",
                        description=(
                            f"External guest '{user.display_name}' ({user.upn}) has not signed in "
                            + (f"for {days_inactive} days." if days_inactive is not None else "(no recorded sign-in).")
                        ),
                        remediation=f"Disable or remove guest account '{user.upn}' if external collaboration has ended.",
                        metadata={"last_sign_in": user.last_sign_in},
                    )
                )

            if direct_roles or inherited_roles or owned_apps:
                role_names = [role_by_id[rid].display_name for rid in direct_roles if rid in role_by_id]
                role_names.extend(
                    role_by_id[rid].display_name for rid, _ in inherited_roles if rid in role_by_id
                )
                results.append(
                    AuditFinding(
                        finding_id=f"GUEST-PRIV-{user.id}",
                        category="Privileged Guest Account",
                        severity="CRITICAL",
                        entity_type="USER",
                        entity_id=user.id,
                        entity_name=user.upn,
                        title=f"Guest account '{user.upn}' holds privileged roles or app ownership",
                        description=(
                            f"External B2B guest '{user.upn}' has roles {role_names or ['none']} "
                            f"and owns {len(owned_apps)} app(s)."
                        ),
                        remediation=(
                            f"Remove '{user.upn}' from all privileged groups/roles and transfer app ownership "
                            "to an internal break-glass or service account."
                        ),
                        metadata={"roles": role_names, "owned_apps": [a.display_name for a in owned_apps]},
                    )
                )

        # Check shadow admin paths (non-direct Global Admin who can reach Global Administrator)
        if user.id not in direct_ga_ids:
            for target_role in PRIVILEGED_TARGET_ROLES:
                if target_role not in {r.display_name for r in tenant.roles}:
                    continue
                path = graph.find_shortest_path(user.id, target_role)
                if path is not None and path.hop_count > 1:
                    chain = " -> ".join(
                        [path.source.label] + [f"[{s.edge_type}] {s.to_node.label}" for s in path.steps]
                    )
                    severity = "CRITICAL" if user.user_type.lower() == "guest" else "HIGH"
                    results.append(
                        AuditFinding(
                            finding_id=f"SHADOW-ADMIN-{user.id}-{target_role.replace(' ', '_')}",
                            category="Shadow Admin Path",
                            severity=severity,
                            entity_type="USER",
                            entity_id=user.id,
                            entity_name=user.upn,
                            title=(
                                f"Shadow admin path: '{user.upn}' ({user.user_type}) -> '{target_role}' "
                                f"in {path.hop_count} hops"
                            ),
                            description=f"Indirect escalation path discovered: {chain}",
                            remediation=(
                                "Break the escalation chain by removing nested group membership, "
                                "removing app ownership, or scoping down Graph permissions."
                            ),
                            metadata={"target_role": target_role, "hops": path.hop_count, "chain": chain},
                        )
                    )
                    break  # Report shortest path to highest privileged role per user

    return results


def _resolve_user(tenant: TenantExport, user_query: str) -> User:
    q = user_query.strip().lower()
    for user in tenant.users:
        if user.upn.lower() == q or user.id.lower() == q or user.display_name.lower() == q:
            return user
    raise ValueError(f"User not found in tenant: '{user_query}'")


def build_offboard_report(
    tenant: TenantExport,
    user_query: str,
    graph: IdentityGraph | None = None,
) -> OffboardReport:
    """Build a prioritized MSP offboarding blast-radius checklist for a user."""
    if graph is None:
        graph = IdentityGraph.from_tenant(tenant)

    user = _resolve_user(tenant, user_query)
    role_by_id = tenant.role_by_id()
    group_by_id = tenant.group_by_id()

    direct_role_ids, inherited_role_tuples = graph.get_user_roles(user.id)
    direct_roles = [role_by_id[rid] for rid in direct_role_ids if rid in role_by_id]
    inherited_roles = [
        (role_by_id[rid], via) for rid, via in inherited_role_tuples if rid in role_by_id
    ]

    direct_gid, transitive_gid = graph.get_user_groups(user.id)
    direct_groups = [group_by_id[gid] for gid in direct_gid if gid in group_by_id]
    transitive_groups = [group_by_id[gid] for gid in transitive_gid if gid in group_by_id]

    owned_apps = [app for app in tenant.apps if user.id in app.owners]
    user_mailboxes = [
        mb for mb in tenant.mailboxes if mb.owner_id == user.id or user.id in mb.delegates
    ]
    user_sites = [site for site in tenant.sharepoint_sites if user.id in site.owners]

    escalation_paths: list[EscalationPath] = []
    for target_role in PRIVILEGED_TARGET_ROLES:
        if target_role in {r.display_name for r in tenant.roles}:
            esc = graph.find_shortest_path(user.id, target_role)
            if esc is not None:
                escalation_paths.append(esc)

    checklist: list[OffboardItem] = []

    # P0 - Immediate session revocation & account disablement
    checklist.append(
        OffboardItem(
            priority="P0",
            category="Session & MFA Revocation",
            action=f"Disable account and revoke all active refresh tokens for {user.upn}",
            details=(
                f"Account enabled: {user.account_enabled} | MFA registered: {user.mfa_registered} | "
                f"User type: {user.user_type}"
            ),
            command_hint=f"Revoke-MgUserSignInSession -UserId '{user.upn}'",
        )
    )

    # P0 - Owned App Registrations / Service Principals (CRITICAL persistence vector)
    for app in owned_apps:
        scopes_str = ", ".join(app.graph_permissions) if app.graph_permissions else "None"
        checklist.append(
            OffboardItem(
                priority="P0",
                category="Owned App Registration (CRITICAL)",
                action=f"Remove '{user.upn}' as owner of App '{app.display_name}' & rotate secrets/certs",
                details=(
                    f"App ID: {app.app_id} | Credentials: {len(app.credentials)} | "
                    f"Graph Scopes: {scopes_str}"
                ),
                command_hint=f"Remove-MgApplicationOwnerByRef -ApplicationId '{app.id}' -DirectoryObjectId '{user.id}'",
            )
        )

    # P0 - Active directory roles
    for role in direct_roles:
        checklist.append(
            OffboardItem(
                priority="P0",
                category="Direct Directory Role",
                action=f"Remove direct assignment to '{role.display_name}'",
                details=f"Privileged role: {role.is_privileged}",
                command_hint=f"Remove-MgRoleManagementDirectoryRoleAssignment -UnifiedRoleAssignmentId '<assignment-id>'",
            )
        )

    for role, via in inherited_roles:
        checklist.append(
            OffboardItem(
                priority="P0",
                category="Inherited Directory Role",
                action=f"Break inherited '{role.display_name}' access via {' -> '.join(via)}",
                details=f"User inherits '{role.display_name}' through nested group or app ownership.",
            )
        )

    # P1 - Guest / External Flag
    if user.user_type.lower() == "guest":
        checklist.append(
            OffboardItem(
                priority="P1",
                category="Guest / External Identity",
                action=f"Delete B2B Guest object '{user.upn}' and audit external sharing links",
                details="External guest identities bypass internal HR offboarding workflows if not tracked.",
                command_hint=f"Remove-MgUser -UserId '{user.id}'",
            )
        )

    # P1 - Group Memberships
    for group in direct_groups:
        role_note = " (Role-Assignable)" if group.is_role_assignable else ""
        checklist.append(
            OffboardItem(
                priority="P1",
                category="Group Membership",
                action=f"Remove from security group '{group.display_name}'{role_note}",
                details=f"Group ID: {group.id}",
                command_hint=f"Remove-MgGroupMemberByRef -GroupId '{group.id}' -DirectoryObjectId '{user.id}'",
            )
        )

    # P2 - Delegated OAuth Grants
    for grant in user.delegated_grants:
        checklist.append(
            OffboardItem(
                priority="P2",
                category="Delegated OAuth Grant",
                action=f"Revoke OAuth2 consent for '{grant.app_name}'",
                details=f"Consent: {grant.consent_type} | Scopes: {', '.join(grant.scopes)}",
            )
        )

    # P2 - Mailbox & SharePoint Ownership
    for mb in user_mailboxes:
        role_label = "Owner" if mb.owner_id == user.id else "Delegate"
        checklist.append(
            OffboardItem(
                priority="P2",
                category="Exchange Mailbox",
                action=f"Convert/archive or remove {role_label} access on '{mb.address}' ({mb.mailbox_type})",
                details=f"Display Name: {mb.display_name}",
            )
        )

    for site in user_sites:
        checklist.append(
            OffboardItem(
                priority="P2",
                category="SharePoint Site Ownership",
                action=f"Reassign Site Collection Admin on '{site.title}'",
                details=f"URL: {site.url}",
            )
        )

    # P3 - MFA method cleanup
    if user.mfa_registered:
        checklist.append(
            OffboardItem(
                priority="P3",
                category="MFA Cleanup",
                action=f"Remove registered MFA authentication methods for '{user.upn}'",
                details="Prevents stale phone/authenticator bindings if account is temporarily retained.",
            )
        )

    return OffboardReport(
        tenant_name=tenant.tenant_name,
        user=user,
        direct_roles=direct_roles,
        inherited_roles=inherited_roles,
        direct_groups=direct_groups,
        transitive_groups=transitive_groups,
        owned_apps=owned_apps,
        delegated_grants=user.delegated_grants,
        mailboxes=user_mailboxes,
        sharepoint_sites=user_sites,
        escalation_paths=escalation_paths,
        checklist=checklist,
    )
