"""Ingestion and serialization for Entra ID / M365 and AD tenant export JSON."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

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


def _require_str(data: dict[str, Any], key: str, context: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Missing or invalid '{key}' in {context}")
    return val


def load_tenant(path: str | Path) -> TenantExport:
    """Load and validate a tenant export JSON file into a TenantExport object."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Tenant export file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)

    if not isinstance(raw, dict):
        raise ValueError("Tenant export root must be a JSON object")

    return tenant_from_dict(raw)


def tenant_from_dict(raw: dict[str, Any]) -> TenantExport:
    """Parse a raw dictionary into a validated TenantExport."""
    tenant_id = _require_str(raw, "tenant_id", "root")
    tenant_name = _require_str(raw, "tenant_name", "root")
    primary_domain = _require_str(raw, "primary_domain", "root")
    exported_at = _require_str(raw, "exported_at", "root")

    users: list[User] = []
    for idx, u in enumerate(raw.get("users", [])):
        ctx = f"users[{idx}]"
        grants = [
            DelegatedGrant(
                app_id=_require_str(g, "app_id", f"{ctx}.delegated_grants[{g_idx}]"),
                app_name=g.get("app_name", g.get("app_id", "Unknown App")),
                scopes=list(g.get("scopes", [])),
                consent_type=g.get("consent_type", "Principal"),
            )
            for g_idx, g in enumerate(u.get("delegated_grants", []))
        ]
        users.append(
            User(
                id=_require_str(u, "id", ctx),
                upn=_require_str(u, "upn", ctx),
                display_name=u.get("display_name", u["upn"]),
                user_type=u.get("user_type", "Member"),
                account_enabled=bool(u.get("account_enabled", True)),
                mfa_registered=bool(u.get("mfa_registered", True)),
                last_sign_in=u.get("last_sign_in"),
                department=u.get("department", ""),
                job_title=u.get("job_title", ""),
                delegated_grants=grants,
            )
        )

    groups: list[Group] = []
    for idx, g in enumerate(raw.get("groups", [])):
        ctx = f"groups[{idx}]"
        groups.append(
            Group(
                id=_require_str(g, "id", ctx),
                display_name=_require_str(g, "display_name", ctx),
                is_role_assignable=bool(g.get("is_role_assignable", False)),
                security_enabled=bool(g.get("security_enabled", True)),
                members=list(g.get("members", [])),
            )
        )

    roles: list[DirectoryRole] = []
    for idx, r in enumerate(raw.get("roles", [])):
        ctx = f"roles[{idx}]"
        roles.append(
            DirectoryRole(
                id=_require_str(r, "id", ctx),
                display_name=_require_str(r, "display_name", ctx),
                is_privileged=bool(r.get("is_privileged", False)),
                assigned_principals=list(r.get("assigned_principals", [])),
            )
        )

    apps: list[ServicePrincipal] = []
    for idx, a in enumerate(raw.get("apps", [])):
        ctx = f"apps[{idx}]"
        creds = [
            AppCredential(
                id=_require_str(c, "id", f"{ctx}.credentials[{c_idx}]"),
                cred_type=c.get("cred_type", "Secret"),
                display_name=c.get("display_name", "Credential"),
                expires_at=_require_str(c, "expires_at", f"{ctx}.credentials[{c_idx}]"),
                created_at=c.get("created_at", ""),
            )
            for c_idx, c in enumerate(a.get("credentials", []))
        ]
        apps.append(
            ServicePrincipal(
                id=_require_str(a, "id", ctx),
                app_id=_require_str(a, "app_id", ctx),
                display_name=_require_str(a, "display_name", ctx),
                owners=list(a.get("owners", [])),
                graph_permissions=list(a.get("graph_permissions", [])),
                credentials=creds,
            )
        )

    mailboxes: list[Mailbox] = []
    for idx, m in enumerate(raw.get("mailboxes", [])):
        ctx = f"mailboxes[{idx}]"
        mailboxes.append(
            Mailbox(
                id=_require_str(m, "id", ctx),
                address=_require_str(m, "address", ctx),
                display_name=m.get("display_name", m["address"]),
                owner_id=_require_str(m, "owner_id", ctx),
                mailbox_type=m.get("mailbox_type", "UserMailbox"),
                delegates=list(m.get("delegates", [])),
            )
        )

    sharepoint_sites: list[SharePointSite] = []
    for idx, s in enumerate(raw.get("sharepoint_sites", [])):
        ctx = f"sharepoint_sites[{idx}]"
        sharepoint_sites.append(
            SharePointSite(
                id=_require_str(s, "id", ctx),
                title=_require_str(s, "title", ctx),
                url=_require_str(s, "url", ctx),
                owners=list(s.get("owners", [])),
            )
        )

    return TenantExport(
        tenant_id=tenant_id,
        tenant_name=tenant_name,
        primary_domain=primary_domain,
        exported_at=exported_at,
        users=users,
        groups=groups,
        roles=roles,
        apps=apps,
        mailboxes=mailboxes,
        sharepoint_sites=sharepoint_sites,
    )


def save_tenant(tenant: TenantExport, path: str | Path) -> Path:
    """Serialize a TenantExport to a formatted JSON file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(asdict(tenant), fh, indent=2)
        fh.write("\n")
    return out_path
