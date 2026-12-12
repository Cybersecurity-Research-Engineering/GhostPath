"""Deterministic graph primitives for evidence-backed attack-path analysis.

This module describes potential reachability from supplied facts. It does not
exploit systems, verify compromise, or infer missing permissions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, slots=True)
class Node:
    """An identity, workload, role, or resource in an assessment graph."""

    id: str
    kind: str
    label: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Edge:
    """A directed, evidence-backed relationship between two graph nodes."""

    source: str
    target: str
    relationship: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AttackPath:
    """A candidate directed path; it is not proof of successful compromise."""

    nodes: tuple[str, ...]
    relationships: tuple[str, ...]
    evidence: tuple[str, ...]


class GraphError(ValueError):
    """Raised when graph input is malformed or internally inconsistent."""


class AttackGraph:
    """Small deterministic directed graph with bounded simple-path search."""

    def __init__(self, nodes: Iterable[Node], edges: Iterable[Edge]) -> None:
        node_list = tuple(nodes)
        edge_list = tuple(edges)
        self.nodes: dict[str, Node] = {}

        for node in node_list:
            if not node.id.strip():
                raise GraphError("Node IDs must not be empty")
            if node.id in self.nodes:
                raise GraphError(f"Duplicate node ID: {node.id}")
            self.nodes[node.id] = node

        self.adjacency: dict[str, list[Edge]] = {node_id: [] for node_id in self.nodes}
        for edge in edge_list:
            if edge.source not in self.nodes:
                raise GraphError(f"Unknown edge source: {edge.source}")
            if edge.target not in self.nodes:
                raise GraphError(f"Unknown edge target: {edge.target}")
            if edge.source == edge.target:
                raise GraphError("Self-referential edges are not supported")
            self.adjacency[edge.source].append(edge)

        for outgoing in self.adjacency.values():
            outgoing.sort(key=lambda item: (item.target, item.relationship))

    def find_paths(self, source: str, target: str, max_hops: int = 6) -> list[AttackPath]:
        """Return deterministic simple paths from source to target.

        max_hops counts edges, not nodes. Cycles are avoided by tracking nodes
        already present in the current path.
        """
        if source not in self.nodes:
            raise GraphError(f"Unknown source node: {source}")
        if target not in self.nodes:
            raise GraphError(f"Unknown target node: {target}")
        if max_hops < 1:
            raise GraphError("max_hops must be at least 1")
        if source == target:
            return []

        results: list[AttackPath] = []

        def walk(
            current: str,
            path_nodes: tuple[str, ...],
            relationships: tuple[str, ...],
            evidence: tuple[str, ...],
        ) -> None:
            hops = len(relationships)
            if hops >= max_hops:
                return
            for edge in self.adjacency[current]:
                if edge.target in path_nodes:
                    continue
                next_nodes = path_nodes + (edge.target,)
                next_relationships = relationships + (edge.relationship,)
                next_evidence = evidence + edge.evidence + self.nodes[edge.target].evidence
                if edge.target == target:
                    results.append(
                        AttackPath(
                            nodes=next_nodes,
                            relationships=next_relationships,
                            evidence=tuple(dict.fromkeys(next_evidence)),
                        )
                    )
                else:
                    walk(edge.target, next_nodes, next_relationships, next_evidence)

        walk(source, (source,), (), self.nodes[source].evidence)
        return results
