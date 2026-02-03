"""Unit tests for the IdentityGraph engine, SQLite cache, and BFS path finder."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from iam_blast.fixtures import generate_sample_tenant
from iam_blast.graph import IdentityGraph


def test_graph_sqlite_cache_roundtrip(tmp_path: Path) -> None:
    tenant = generate_sample_tenant(datetime(2026, 6, 1, tzinfo=timezone.utc))
    db_path = tmp_path / "graph_cache.db"

    graph = IdentityGraph.from_tenant(tenant, cache_path=db_path)
    assert db_path.exists()
    assert graph.node_count > 0
    assert graph.edge_count > 0

    reloaded = IdentityGraph.from_sqlite(db_path)
    assert reloaded.node_count == graph.node_count
    assert reloaded.edge_count == graph.edge_count


def test_guest_nested_group_escalation_to_global_admin() -> None:
    tenant = generate_sample_tenant(datetime(2026, 6, 1, tzinfo=timezone.utc))
    graph = IdentityGraph.from_tenant(tenant)

    path = graph.find_shortest_path(
        "guest.vendor@partner-it.example#EXT#@contoso-msp.com",
        "Global Administrator",
    )
    assert path is not None
    assert path.hop_count == 5
    edge_types = [s.edge_type for s in path.steps]
    assert edge_types == [
        "MEMBER_OF",
        "MEMBER_OF",
        "MEMBER_OF",
        "HAS_ROLE",
        "CAN_ESCALATE_TO",
    ]
    assert path.steps[-1].to_node.label == "Global Administrator"


def test_app_owner_escalation_to_global_admin() -> None:
    tenant = generate_sample_tenant(datetime(2026, 6, 1, tzinfo=timezone.utc))
    graph = IdentityGraph.from_tenant(tenant)

    path = graph.find_shortest_path("bob.ops@contoso-msp.com", "Global Administrator")
    assert path is not None
    assert path.hop_count == 3
    assert [s.edge_type for s in path.steps] == ["OWNS", "HAS_SCOPE", "CAN_GRANT_ROLE"]
    assert path.steps[0].to_node.label == "Legacy-Sync-Daemon"


def test_unreachable_user_returns_none() -> None:
    tenant = generate_sample_tenant(datetime(2026, 6, 1, tzinfo=timezone.utc))
    graph = IdentityGraph.from_tenant(tenant)

    path = graph.find_shortest_path("carol.hr@contoso-msp.com", "Global Administrator")
    assert path is None


def test_unknown_source_raises_value_error() -> None:
    tenant = generate_sample_tenant(datetime(2026, 6, 1, tzinfo=timezone.utc))
    graph = IdentityGraph.from_tenant(tenant)

    with pytest.raises(ValueError, match="Source principal not found"):
        graph.find_shortest_path("nobody@contoso-msp.com", "Global Administrator")
