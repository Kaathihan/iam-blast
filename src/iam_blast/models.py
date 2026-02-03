"""Data models for Entra ID / M365 and AD tenant exports, graph nodes, and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class DelegatedGrant:
    """Represents a user-consented or admin-consented delegated OAuth2 grant."""

    app_id: str
    app_name: str
    scopes: list[str] = field(default_factory=list)
    consent_type: str = "Principal"  # "Principal" or "AllPrincipals"


@dataclass(slots=True)
class User:
    """Represents an Entra ID / AD user or B2B guest account."""

    id: str
    upn: str
    display_name: str
    user_type: str = "Member"  # "Member" or "Guest"
    account_enabled: bool = True
    mfa_registered: bool = True
    last_sign_in: str | None = None
    department: str = ""
    job_title: str = ""
    delegated_grants: list[DelegatedGrant] = field(default_factory=list)


@dataclass(slots=True)
class Group:
    """Represents a security group or role-assignable group."""

    id: str
    display_name: str
    is_role_assignable: bool = False
    security_enabled: bool = True
    members: list[str] = field(default_factory=list)  # user IDs or nested group IDs


@dataclass(slots=True)
class DirectoryRole:
    """Represents an Entra ID directory role."""

    id: str
    display_name: str
    is_privileged: bool = False
    assigned_principals: list[str] = field(default_factory=list)  # user, group, or app IDs


@dataclass(slots=True)
class AppCredential:
    """Represents a client secret or certificate attached to an App Registration."""

    id: str
    cred_type: str  # "Secret" or "Certificate"
    display_name: str
    expires_at: str
    created_at: str = ""


@dataclass(slots=True)
class ServicePrincipal:
    """Represents an App Registration / Enterprise Application (Service Principal)."""

    id: str
    app_id: str
    display_name: str
    owners: list[str] = field(default_factory=list)  # user IDs
    graph_permissions: list[str] = field(default_factory=list)
    credentials: list[AppCredential] = field(default_factory=list)


@dataclass(slots=True)
class Mailbox:
    """Represents an Exchange Online mailbox and its delegation/ownership."""

    id: str
    address: str
    display_name: str
    owner_id: str
    mailbox_type: str = "UserMailbox"  # "UserMailbox" or "SharedMailbox"
    delegates: list[str] = field(default_factory=list)


@dataclass(slots=True)
class SharePointSite:
    """Represents a SharePoint Online site collection and its owners."""

    id: str
    title: str
    url: str
    owners: list[str] = field(default_factory=list)


@dataclass(slots=True)
class TenantExport:
    """Top-level normalized representation of a tenant export."""

    tenant_id: str
    tenant_name: str
    primary_domain: str
    exported_at: str
    users: list[User] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    roles: list[DirectoryRole] = field(default_factory=list)
    apps: list[ServicePrincipal] = field(default_factory=list)
    mailboxes: list[Mailbox] = field(default_factory=list)
    sharepoint_sites: list[SharePointSite] = field(default_factory=list)

    def user_by_id(self) -> dict[str, User]:
        return {u.id: u for u in self.users}

    def group_by_id(self) -> dict[str, Group]:
        return {g.id: g for g in self.groups}

    def role_by_id(self) -> dict[str, DirectoryRole]:
        return {r.id: r for r in self.roles}

    def app_by_id(self) -> dict[str, ServicePrincipal]:
        return {a.id: a for a in self.apps}


@dataclass(slots=True)
class GraphNode:
    """A node in the identity & permission blast-radius graph."""

    id: str
    node_type: str  # USER, GROUP, ROLE, APP, GRAPH_PERMISSION
    label: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class GraphEdge:
    """A directed edge in the identity & permission blast-radius graph."""

    source: str
    target: str
    edge_type: str  # MEMBER_OF, HAS_ROLE, OWNS, HAS_SCOPE, CAN_GRANT_ROLE, CAN_ESCALATE_TO
    reason: str = ""


@dataclass(slots=True)
class PathStep:
    """Single hop in an escalation path."""

    from_node: GraphNode
    to_node: GraphNode
    edge_type: str
    reason: str


@dataclass(slots=True)
class EscalationPath:
    """Shortest escalation path from a source principal to a target role."""

    source: GraphNode
    target: GraphNode
    steps: list[PathStep] = field(default_factory=list)

    @property
    def hop_count(self) -> int:
        return len(self.steps)


@dataclass(slots=True)
class AuditFinding:
    """A single security hygiene or blast-radius finding."""

    finding_id: str
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    entity_type: str
    entity_id: str
    entity_name: str
    title: str
    description: str
    remediation: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class OffboardItem:
    """A single prioritized action item in an offboarding checklist."""

    priority: str  # P0, P1, P2, P3
    category: str
    action: str
    details: str
    command_hint: str = ""


@dataclass(slots=True)
class OffboardReport:
    """Structured offboarding blast-radius report for a user."""

    tenant_name: str
    user: User
    direct_roles: list[DirectoryRole] = field(default_factory=list)
    inherited_roles: list[tuple[DirectoryRole, list[str]]] = field(default_factory=list)
    direct_groups: list[Group] = field(default_factory=list)
    transitive_groups: list[Group] = field(default_factory=list)
    owned_apps: list[ServicePrincipal] = field(default_factory=list)
    delegated_grants: list[DelegatedGrant] = field(default_factory=list)
    mailboxes: list[Mailbox] = field(default_factory=list)
    sharepoint_sites: list[SharePointSite] = field(default_factory=list)
    escalation_paths: list[EscalationPath] = field(default_factory=list)
    checklist: list[OffboardItem] = field(default_factory=list)
