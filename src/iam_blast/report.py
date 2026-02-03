"""Formatters for terminal, Markdown, and JSON outputs."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from iam_blast.models import AuditFinding, EscalationPath, OffboardReport


def format_path_text(path: EscalationPath | None, source_query: str, target_query: str) -> str:
    """Format a shortest escalation path for terminal output."""
    if path is None:
        return f"No escalation path found from '{source_query}' to '{target_query}'."

    if path.hop_count == 0:
        return f"'{path.source.label}' IS already '{path.target.label}' (0 hops)."

    lines = [
        f"Escalation Path Found ({path.hop_count} hops): {path.source.label} -> {path.target.label}",
        "-" * 72,
    ]
    for idx, step in enumerate(path.steps, start=1):
        lines.append(
            f"  [{idx}] ({step.from_node.node_type}) {step.from_node.label}"
            f" --[{step.edge_type}]--> ({step.to_node.node_type}) {step.to_node.label}"
        )
        lines.append(f"      Why: {step.reason}")
    return "\n".join(lines)


def format_path_json(path: EscalationPath | None, source_query: str, target_query: str) -> str:
    """Format an escalation path as JSON."""
    if path is None:
        return json.dumps(
            {
                "reachable": False,
                "source": source_query,
                "target": target_query,
                "hop_count": None,
                "steps": [],
            },
            indent=2,
        )
    return json.dumps(
        {
            "reachable": True,
            "source": {"id": path.source.id, "type": path.source.node_type, "label": path.source.label},
            "target": {"id": path.target.id, "type": path.target.node_type, "label": path.target.label},
            "hop_count": path.hop_count,
            "steps": [
                {
                    "from": {"id": s.from_node.id, "type": s.from_node.node_type, "label": s.from_node.label},
                    "to": {"id": s.to_node.id, "type": s.to_node.node_type, "label": s.to_node.label},
                    "edge_type": s.edge_type,
                    "reason": s.reason,
                }
                for s in path.steps
            ],
        },
        indent=2,
    )


def format_offboard_markdown(report: OffboardReport) -> str:
    """Render an OffboardReport as a prioritized MSP Markdown checklist."""
    u = report.user
    lines = [
        f"# Offboarding Blast-Radius Checklist: `{u.upn}`",
        "",
        f"- **Tenant:** {report.tenant_name}",
        f"- **Display Name:** {u.display_name}",
        f"- **User Type:** {u.user_type}",
        f"- **Account Enabled:** {u.account_enabled}",
        f"- **MFA Registered:** {u.mfa_registered}",
        f"- **Last Sign-In:** {u.last_sign_in or 'Unknown'}",
        f"- **Department / Title:** {u.department or 'N/A'} / {u.job_title or 'N/A'}",
        "",
        "## Blast-Radius Summary",
        "",
        f"- **Direct Roles:** {len(report.direct_roles)}",
        f"- **Inherited Roles:** {len(report.inherited_roles)}",
        f"- **Group Memberships:** {len(report.direct_groups)} direct, {len(report.transitive_groups)} transitive",
        f"- **Owned App Registrations (CRITICAL):** {len(report.owned_apps)}",
        f"- **Delegated OAuth Grants:** {len(report.delegated_grants)}",
        f"- **Mailboxes (Owner/Delegate):** {len(report.mailboxes)}",
        f"- **SharePoint Sites Owned:** {len(report.sharepoint_sites)}",
        "",
    ]

    if report.escalation_paths:
        lines.extend(["## Privilege Escalation Paths Detected", ""])
        for esc in report.escalation_paths:
            chain = " -> ".join(
                [esc.source.label] + [f"[{s.edge_type}] {s.to_node.label}" for s in esc.steps]
            )
            lines.append(f"- **{esc.target.label}** ({esc.hop_count} hops): `{chain}`")
        lines.append("")

    lines.extend(["## Prioritized Action Checklist", ""])
    for item in report.checklist:
        lines.append(f"- [ ] **[{item.priority}] {item.category}:** {item.action}")
        lines.append(f"  - *Details:* {item.details}")
        if item.command_hint:
            lines.append(f"  - *Command:* `{item.command_hint}`")

    lines.append("")
    return "\n".join(lines)


def format_offboard_text(report: OffboardReport) -> str:
    """Render an OffboardReport for terminal output."""
    u = report.user
    lines = [
        f"Offboarding Blast-Radius: {u.upn} ({u.user_type}) - {report.tenant_name}",
        "=" * 72,
        f"Direct Roles: {len(report.direct_roles)} | Inherited Roles: {len(report.inherited_roles)} | "
        f"Owned Apps: {len(report.owned_apps)} | Groups: {len(report.direct_groups)} direct / {len(report.transitive_groups)} transitive",
        "",
        "Prioritized Checklist:",
    ]
    for item in report.checklist:
        lines.append(f"  [ ] [{item.priority}] ({item.category}) {item.action}")
        lines.append(f"      {item.details}")
    return "\n".join(lines)


def format_audit_text(findings: list[AuditFinding], tenant_name: str) -> str:
    """Format Tenant Hygiene Audit findings for terminal output."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"Tenant Hygiene Audit: {tenant_name}",
        "=" * 72,
        (
            f"Total Findings: {len(findings)} | "
            f"CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | "
            f"MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']}"
        ),
        "",
    ]
    for f in findings:
        lines.append(f"[{f.severity}] ({f.category}) {f.title}")
        lines.append(f"  Detail: {f.description}")
        lines.append(f"  Fix:    {f.remediation}")
    return "\n".join(lines)


def format_audit_markdown(findings: list[AuditFinding], tenant_name: str) -> str:
    """Render Tenant Hygiene Audit findings as a Markdown report."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"# Tenant Hygiene & Blast-Radius Audit: {tenant_name}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| CRITICAL | {counts['CRITICAL']} |",
        f"| HIGH | {counts['HIGH']} |",
        f"| MEDIUM | {counts['MEDIUM']} |",
        f"| LOW | {counts['LOW']} |",
        "",
        "## Findings",
        "",
    ]
    for f in findings:
        lines.extend(
            [
                f"### [{f.severity}] {f.title}",
                f"- **ID:** `{f.finding_id}`",
                f"- **Category:** {f.category}",
                f"- **Entity:** `{f.entity_name}` (`{f.entity_type}` / `{f.entity_id}`)",
                f"- **Description:** {f.description}",
                f"- **Remediation:** {f.remediation}",
                "",
            ]
        )
    return "\n".join(lines)


def format_audit_json(findings: list[AuditFinding], tenant_name: str) -> str:
    """Serialize Tenant Hygiene Audit findings to JSON."""
    payload = {
        "tenant_name": tenant_name,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def write_text_file(content: str, path: str | Path) -> Path:
    """Write text content to a file, creating parent directories if needed."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")
    return out
