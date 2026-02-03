"""Unit tests for Tenant Hygiene Audit and Offboarding Blast-Radius reports."""

from __future__ import annotations

from datetime import datetime, timezone

from iam_blast.auditor import audit_tenant, build_offboard_report
from iam_blast.fixtures import generate_sample_tenant
from iam_blast.graph import IdentityGraph


def test_audit_tenant_detects_all_hygiene_categories() -> None:
    ref = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    tenant = generate_sample_tenant(reference_time=ref)
    graph = IdentityGraph.from_tenant(tenant)

    findings = audit_tenant(tenant, graph=graph, as_of=ref)
    categories = {f.category for f in findings}

    assert "Over-Privileged Graph Scope" in categories
    assert "Expiring App Credential" in categories
    assert "Expired App Credential" in categories
    assert "Stale Guest Account" in categories
    assert "Privileged Guest Account" in categories
    assert "Shadow Admin Path" in categories

    severities = {f.severity for f in findings}
    assert "CRITICAL" in severities
    assert "HIGH" in severities
    assert "MEDIUM" in severities


def test_offboard_report_for_app_owner_bob() -> None:
    ref = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    tenant = generate_sample_tenant(reference_time=ref)
    graph = IdentityGraph.from_tenant(tenant)

    report = build_offboard_report(tenant, "bob.ops@contoso-msp.com", graph=graph)
    assert report.user.id == "usr-bob"
    assert len(report.owned_apps) == 1
    assert report.owned_apps[0].display_name == "Legacy-Sync-Daemon"
    assert len(report.delegated_grants) == 1
    assert len(report.mailboxes) == 1
    assert len(report.sharepoint_sites) == 1
    assert len(report.escalation_paths) >= 1

    categories = [item.category for item in report.checklist]
    assert "Session & MFA Revocation" in categories
    assert "Owned App Registration (CRITICAL)" in categories
    assert "Delegated OAuth Grant" in categories
    assert "SharePoint Site Ownership" in categories


def test_offboard_report_for_guest_vendor() -> None:
    ref = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    tenant = generate_sample_tenant(reference_time=ref)
    graph = IdentityGraph.from_tenant(tenant)

    report = build_offboard_report(
        tenant,
        "guest.vendor@partner-it.example#EXT#@contoso-msp.com",
        graph=graph,
    )
    assert report.user.user_type == "Guest"
    assert len(report.inherited_roles) == 1
    assert report.inherited_roles[0][0].display_name == "Privileged Role Administrator"
    assert len(report.direct_groups) == 1
    assert len(report.transitive_groups) == 2

    categories = [item.category for item in report.checklist]
    assert "Guest / External Identity" in categories
    assert "Inherited Directory Role" in categories
