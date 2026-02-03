"""Directed identity & permission graph engine with in-memory BFS and SQLite cache."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict, deque
from pathlib import Path

from iam_blast.models import (
    EscalationPath,
    GraphEdge,
    GraphNode,
    PathStep,
    TenantExport,
)

# Graph permissions that allow direct role assignment or directory-wide privilege escalation
ROLE_GRANTING_SCOPES: dict[str, str] = {
    "RoleManagement.ReadWrite.Directory": (
        "App holds RoleManagement.ReadWrite.Directory and can assign any Entra ID directory role"
    ),
    "Directory.ReadWrite.All": (
        "App holds Directory.ReadWrite.All and can modify role assignments and group memberships"
    ),
}

# Roles that can directly escalate to Global Administrator
ROLE_ESCALATIONS: dict[str, list[tuple[str, str]]] = {
    "Privileged Role Administrator": [
        (
            "Global Administrator",
            "Privileged Role Administrator can manage all directory role assignments including Global Administrator",
        )
    ],
}


def _scope_node_id(scope: str) -> str:
    return f"scope:{scope}"


class IdentityGraph:
    """Directed graph of identities, groups, apps, Graph scopes, and directory roles."""

    def __init__(self) -> None:
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._adj: dict[str, list[GraphEdge]] = defaultdict(list)

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: GraphEdge) -> None:
        self.edges.append(edge)
        self._adj[edge.source].append(edge)

    @classmethod
    def from_tenant(
        cls,
        tenant: TenantExport,
        cache_path: str | Path | None = None,
    ) -> IdentityGraph:
        """Build an IdentityGraph from a TenantExport and optionally persist to SQLite."""
        graph = cls()

        # 1. Add user nodes
        for user in tenant.users:
            graph.add_node(
                GraphNode(
                    id=user.id,
                    node_type="USER",
                    label=user.upn,
                    metadata={
                        "display_name": user.display_name,
                        "user_type": user.user_type,
                        "account_enabled": user.account_enabled,
                        "mfa_registered": user.mfa_registered,
                    },
                )
            )

        # 2. Add group nodes
        for group in tenant.groups:
            graph.add_node(
                GraphNode(
                    id=group.id,
                    node_type="GROUP",
                    label=group.display_name,
                    metadata={"is_role_assignable": group.is_role_assignable},
                )
            )

        # 3. Add role nodes
        role_by_name: dict[str, str] = {}
        for role in tenant.roles:
            graph.add_node(
                GraphNode(
                    id=role.id,
                    node_type="ROLE",
                    label=role.display_name,
                    metadata={"is_privileged": role.is_privileged},
                )
            )
            role_by_name[role.display_name] = role.id

        # 4. Add app / service principal nodes and scope nodes
        for app in tenant.apps:
            graph.add_node(
                GraphNode(
                    id=app.id,
                    node_type="APP",
                    label=app.display_name,
                    metadata={"app_id": app.app_id},
                )
            )
            for scope in app.graph_permissions:
                s_id = _scope_node_id(scope)
                if s_id not in graph.nodes:
                    graph.add_node(
                        GraphNode(
                            id=s_id,
                            node_type="GRAPH_PERMISSION",
                            label=scope,
                        )
                    )
                graph.add_edge(
                    GraphEdge(
                        source=app.id,
                        target=s_id,
                        edge_type="HAS_SCOPE",
                        reason=f"App '{app.display_name}' is granted Graph permission '{scope}'",
                    )
                )

            for owner_id in app.owners:
                if owner_id in graph.nodes:
                    owner_label = graph.nodes[owner_id].label
                    graph.add_edge(
                        GraphEdge(
                            source=owner_id,
                            target=app.id,
                            edge_type="OWNS",
                            reason=f"'{owner_label}' is an owner of App '{app.display_name}' and can add secrets/certificates",
                        )
                    )

        # 5. Group memberships (USER -> MEMBER_OF -> GROUP, GROUP -> MEMBER_OF -> GROUP)
        for group in tenant.groups:
            for member_id in group.members:
                if member_id in graph.nodes:
                    member_node = graph.nodes[member_id]
                    graph.add_edge(
                        GraphEdge(
                            source=member_id,
                            target=group.id,
                            edge_type="MEMBER_OF",
                            reason=f"{member_node.node_type.title()} '{member_node.label}' is a member of group '{group.display_name}'",
                        )
                    )

        # 6. Role assignments (USER/GROUP/APP -> HAS_ROLE -> ROLE)
        for role in tenant.roles:
            for principal_id in role.assigned_principals:
                if principal_id in graph.nodes:
                    p_node = graph.nodes[principal_id]
                    graph.add_edge(
                        GraphEdge(
                            source=principal_id,
                            target=role.id,
                            edge_type="HAS_ROLE",
                            reason=f"{p_node.node_type.title()} '{p_node.label}' is assigned directory role '{role.display_name}'",
                        )
                    )

        # 7. Privilege escalation edges from dangerous Graph scopes to privileged roles
        for scope, explanation in ROLE_GRANTING_SCOPES.items():
            s_id = _scope_node_id(scope)
            if s_id in graph.nodes:
                for target_role_name in ("Global Administrator", "Privileged Role Administrator"):
                    target_role_id = role_by_name.get(target_role_name)
                    if target_role_id:
                        graph.add_edge(
                            GraphEdge(
                                source=s_id,
                                target=target_role_id,
                                edge_type="CAN_GRANT_ROLE",
                                reason=f"{explanation} -> '{target_role_name}'",
                            )
                        )

        # 8. Role-to-role escalation edges (e.g., Privileged Role Administrator -> Global Administrator)
        for source_role_name, targets in ROLE_ESCALATIONS.items():
            src_id = role_by_name.get(source_role_name)
            if not src_id:
                continue
            for target_role_name, explanation in targets:
                tgt_id = role_by_name.get(target_role_name)
                if tgt_id:
                    graph.add_edge(
                        GraphEdge(
                            source=src_id,
                            target=tgt_id,
                            edge_type="CAN_ESCALATE_TO",
                            reason=explanation,
                        )
                    )

        if cache_path is not None:
            graph.to_sqlite(cache_path)

        return graph

    def to_sqlite(self, db_path: str | Path) -> Path:
        """Persist the graph nodes and edges to a SQLite database cache."""
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(path))
        try:
            with conn:
                conn.execute("DROP TABLE IF EXISTS edges")
                conn.execute("DROP TABLE IF EXISTS nodes")
                conn.execute(
                    """
                    CREATE TABLE nodes (
                        id TEXT PRIMARY KEY,
                        node_type TEXT NOT NULL,
                        label TEXT NOT NULL,
                        metadata_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE edges (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        source TEXT NOT NULL,
                        target TEXT NOT NULL,
                        edge_type TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        FOREIGN KEY (source) REFERENCES nodes(id),
                        FOREIGN KEY (target) REFERENCES nodes(id)
                    )
                    """
                )
                conn.execute("CREATE INDEX idx_edges_source ON edges(source)")
                conn.execute("CREATE INDEX idx_edges_target ON edges(target)")

                conn.executemany(
                    "INSERT INTO nodes (id, node_type, label, metadata_json) VALUES (?, ?, ?, ?)",
                    [
                        (n.id, n.node_type, n.label, json.dumps(n.metadata))
                        for n in self.nodes.values()
                    ],
                )
                conn.executemany(
                    "INSERT INTO edges (source, target, edge_type, reason) VALUES (?, ?, ?, ?)",
                    [(e.source, e.target, e.edge_type, e.reason) for e in self.edges],
                )
        finally:
            conn.close()
        return path

    @classmethod
    def from_sqlite(cls, db_path: str | Path) -> IdentityGraph:
        """Load an IdentityGraph from a SQLite cache database."""
        path = Path(db_path)
        if not path.exists():
            raise FileNotFoundError(f"SQLite cache file not found: {path}")

        graph = cls()
        conn = sqlite3.connect(str(path))
        try:
            for row in conn.execute("SELECT id, node_type, label, metadata_json FROM nodes"):
                graph.add_node(
                    GraphNode(
                        id=row[0],
                        node_type=row[1],
                        label=row[2],
                        metadata=json.loads(row[3]),
                    )
                )
            for row in conn.execute("SELECT source, target, edge_type, reason FROM edges"):
                graph.add_edge(
                    GraphEdge(
                        source=row[0],
                        target=row[1],
                        edge_type=row[2],
                        reason=row[3],
                    )
                )
        finally:
            conn.close()
        return graph

    def resolve_node(self, query: str, preferred_types: tuple[str, ...] | None = None) -> GraphNode | None:
        """Resolve a node by exact ID, label (UPN/display name), or display_name metadata."""
        q = query.strip().lower()
        candidates = list(self.nodes.values())
        if preferred_types:
            filtered = [n for n in candidates if n.node_type in preferred_types]
            if filtered:
                candidates = filtered

        for node in candidates:
            if node.id.lower() == q or node.label.lower() == q:
                return node

        for node in candidates:
            dn = str(node.metadata.get("display_name", "")).lower()
            if dn and dn == q:
                return node

        return None

    def find_shortest_path(
        self,
        source_query: str,
        target_query: str,
    ) -> EscalationPath | None:
        """Find the shortest directed escalation path using BFS."""
        source_node = self.resolve_node(source_query)
        if source_node is None:
            raise ValueError(f"Source principal not found in graph: '{source_query}'")

        target_node = self.resolve_node(target_query, preferred_types=("ROLE",))
        if target_node is None:
            target_node = self.resolve_node(target_query)
        if target_node is None:
            raise ValueError(f"Target role/node not found in graph: '{target_query}'")

        if source_node.id == target_node.id:
            return EscalationPath(source=source_node, target=target_node, steps=[])

        queue: deque[str] = deque([source_node.id])
        visited: set[str] = {source_node.id}
        parent_edge: dict[str, GraphEdge] = {}

        while queue:
            current = queue.popleft()
            for edge in self._adj.get(current, []):
                if edge.target in visited:
                    continue
                visited.add(edge.target)
                parent_edge[edge.target] = edge
                if edge.target == target_node.id:
                    return self._reconstruct_path(source_node, target_node, parent_edge)
                queue.append(edge.target)

        return None

    def _reconstruct_path(
        self,
        source_node: GraphNode,
        target_node: GraphNode,
        parent_edge: dict[str, GraphEdge],
    ) -> EscalationPath:
        edges: list[GraphEdge] = []
        cursor = target_node.id
        while cursor != source_node.id:
            edge = parent_edge[cursor]
            edges.append(edge)
            cursor = edge.source
        edges.reverse()

        steps = [
            PathStep(
                from_node=self.nodes[e.source],
                to_node=self.nodes[e.target],
                edge_type=e.edge_type,
                reason=e.reason,
            )
            for e in edges
        ]
        return EscalationPath(source=source_node, target=target_node, steps=steps)

    def get_user_groups(self, user_id: str) -> tuple[list[str], list[str]]:
        """Return (direct_group_ids, transitive_group_ids) for a user."""
        direct: list[str] = []
        for edge in self._adj.get(user_id, []):
            if edge.edge_type == "MEMBER_OF" and self.nodes[edge.target].node_type == "GROUP":
                direct.append(edge.target)

        visited: set[str] = set(direct)
        queue: deque[str] = deque(direct)
        transitive: list[str] = []

        while queue:
            gid = queue.popleft()
            for edge in self._adj.get(gid, []):
                if edge.edge_type == "MEMBER_OF" and edge.target not in visited:
                    visited.add(edge.target)
                    transitive.append(edge.target)
                    queue.append(edge.target)

        return direct, transitive

    def get_user_roles(self, user_id: str) -> tuple[list[str], list[tuple[str, list[str]]]]:
        """Return (direct_role_ids, [(role_id, via_labels), ...]) for a user."""
        direct_roles: list[str] = []
        for edge in self._adj.get(user_id, []):
            if edge.edge_type == "HAS_ROLE":
                direct_roles.append(edge.target)

        # BFS across MEMBER_OF and OWNS to find indirect HAS_ROLE assignments
        inherited: list[tuple[str, list[str]]] = []
        seen_role_via: set[tuple[str, str]] = set()
        queue: deque[tuple[str, list[str]]] = deque()

        for edge in self._adj.get(user_id, []):
            if edge.edge_type in ("MEMBER_OF", "OWNS"):
                target_label = self.nodes[edge.target].label
                queue.append((edge.target, [target_label]))

        visited_nodes: set[str] = set()
        while queue:
            curr_id, via = queue.popleft()
            if curr_id in visited_nodes:
                continue
            visited_nodes.add(curr_id)

            for edge in self._adj.get(curr_id, []):
                if edge.edge_type == "HAS_ROLE":
                    key = (edge.target, " -> ".join(via))
                    if key not in seen_role_via:
                        seen_role_via.add(key)
                        inherited.append((edge.target, via))
                elif edge.edge_type == "MEMBER_OF" and edge.target not in visited_nodes:
                    next_label = self.nodes[edge.target].label
                    queue.append((edge.target, [*via, next_label]))

        return direct_roles, inherited
