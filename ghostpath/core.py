"""Deterministic graph primitives for evidence-backed attack-path analysis.

This module computes candidate reachability from supplied facts. It does not
exploit systems, verify compromise, or infer missing permissions.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


def _require_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GraphError(f"{field} must be a non-empty string")
    return value


def _validate_evidence(items: tuple[str, ...], field: str) -> None:
    if not isinstance(items, tuple):
        raise GraphError(f"{field} must be a tuple of evidence identifiers")
    for item in items:
        _require_text(item, f"{field} entry")


@dataclass(frozen=True, slots=True)
class Node:
    """An identity, workload, role, or resource in an assessment graph."""
    id: str
    kind: str
    label: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Edge:
    """A directed relationship asserted by supplied assessment data."""
    source: str
    target: str
    relationship: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AttackPath:
    """A candidate directed path; never proof of successful compromise."""
    nodes: tuple[str, ...]
    relationships: tuple[str, ...]
    evidence: tuple[str, ...]


class GraphError(ValueError):
    """Raised when graph input is malformed or internally inconsistent."""


class AttackGraph:
    """Deterministic directed graph with bounded simple-path enumeration."""

    def __init__(self, nodes: Iterable[Node], edges: Iterable[Edge]) -> None:
        node_list = tuple(nodes)
        edge_list = tuple(edges)
        self.nodes: dict[str, Node] = {}

        for node in node_list:
            if not isinstance(node, Node):
                raise GraphError("Every node must be a Node instance")
            _require_text(node.id, "Node ID")
            _require_text(node.kind, f"Node kind for {node.id}")
            _require_text(node.label, f"Node label for {node.id}")
            _validate_evidence(node.evidence, f"Node evidence for {node.id}")
            if node.id in self.nodes:
                raise GraphError(f"Duplicate node ID: {node.id}")
            self.nodes[node.id] = node

        self.adjacency: dict[str, list[Edge]] = {node_id: [] for node_id in self.nodes}
        for edge in edge_list:
            if not isinstance(edge, Edge):
                raise GraphError("Every edge must be an Edge instance")
            _require_text(edge.source, "Edge source")
            _require_text(edge.target, "Edge target")
            _require_text(edge.relationship, "Edge relationship")
            _validate_evidence(edge.evidence, "Edge evidence")
            if edge.source not in self.nodes:
                raise GraphError(f"Unknown edge source: {edge.source}")
            if edge.target not in self.nodes:
                raise GraphError(f"Unknown edge target: {edge.target}")
            if edge.source == edge.target:
                raise GraphError("Self-referential edges are not supported")
            self.adjacency[edge.source].append(edge)

        for outgoing in self.adjacency.values():
            outgoing.sort(key=lambda item: (item.target, item.relationship, item.evidence))

    def find_paths(
        self,
        source: str,
        target: str,
        max_hops: int = 6,
        max_paths: int = 1_000,
        max_expansions: int = 100_000,
    ) -> list[AttackPath]:
        """Return deterministic simple paths, or fail rather than truncate.

        max_hops counts edges, not nodes. max_paths is a hard safety bound:
        if another path exists beyond the limit, GraphError is raised so a
        caller cannot mistake a partial result for a complete enumeration.
        """
        _require_text(source, "Source node ID")
        _require_text(target, "Target node ID")
        if source not in self.nodes:
            raise GraphError(f"Unknown source node: {source}")
        if target not in self.nodes:
            raise GraphError(f"Unknown target node: {target}")
        if not isinstance(max_hops, int) or isinstance(max_hops, bool) or not 1 <= max_hops <= 64:
            raise GraphError("max_hops must be an integer between 1 and 64")
        if not isinstance(max_paths, int) or isinstance(max_paths, bool) or max_paths < 1:
            raise GraphError("max_paths must be a positive integer")
        if (
            not isinstance(max_expansions, int)
            or isinstance(max_expansions, bool)
            or max_expansions < 1
        ):
            raise GraphError("max_expansions must be a positive integer")
        if source == target:
            return []

        results: list[AttackPath] = []
        # Explicit stack avoids Python recursion-depth failures on user input.
        stack: list[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
            (source, (source,), (), self.nodes[source].evidence)
        ]
        expansions = 0
        while stack:
            current, path_nodes, relationships, evidence = stack.pop()
            if len(relationships) >= max_hops:
                continue
            # Reverse push preserves ascending adjacency order during DFS.
            for edge in reversed(self.adjacency[current]):
                expansions += 1
                if expansions > max_expansions:
                    raise GraphError(
                        f"Expansion limit exceeded ({max_expansions}); narrow the graph or hop limit"
                    )
                if edge.target in path_nodes:
                    continue
                next_nodes = path_nodes + (edge.target,)
                next_relationships = relationships + (edge.relationship,)
                next_evidence = tuple(dict.fromkeys(
                    evidence + edge.evidence + self.nodes[edge.target].evidence
                ))
                if edge.target == target:
                    if len(results) >= max_paths:
                        raise GraphError(
                            f"Path limit exceeded ({max_paths}); narrow the graph or hop limit"
                        )
                    results.append(AttackPath(next_nodes, next_relationships, next_evidence))
                else:
                    stack.append((edge.target, next_nodes, next_relationships, next_evidence))
        return results
