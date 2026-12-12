from __future__ import annotations

import json

import pytest

from ghostpath.cli import load_graph
from ghostpath.core import AttackGraph, Edge, GraphError, Node


def test_rejects_blank_node_fields() -> None:
    with pytest.raises(GraphError, match="Node ID"):
        AttackGraph([Node(" ", "identity", "User")], [])


def test_rejects_non_string_evidence() -> None:
    with pytest.raises(GraphError, match="evidence entry"):
        AttackGraph([Node("user", "identity", "User", (123,))], [])


def test_rejects_unknown_edge_endpoint() -> None:
    with pytest.raises(GraphError, match="Unknown edge target"):
        AttackGraph([Node("user", "identity", "User")], [
            Edge("user", "missing", "can_access")
        ])


def test_rejects_invalid_hop_limits() -> None:
    graph = AttackGraph([Node("a", "identity", "A"), Node("b", "resource", "B")], [
        Edge("a", "b", "can_reach")
    ])
    for value in (0, 65, True):
        with pytest.raises(GraphError, match="max_hops"):
            graph.find_paths("a", "b", max_hops=value)


def test_path_limit_fails_instead_of_silently_truncating() -> None:
    graph = AttackGraph(
        [Node("s", "identity", "Source"), Node("a", "role", "A"),
         Node("b", "role", "B"), Node("t", "resource", "Target")],
        [Edge("s", "a", "assume"), Edge("s", "b", "assume"),
         Edge("a", "t", "read"), Edge("b", "t", "read")],
    )
    with pytest.raises(GraphError, match="Path limit exceeded"):
        graph.find_paths("s", "t", max_paths=1)


def test_expansion_limit_fails_explicitly() -> None:
    graph = AttackGraph(
        [Node("s", "identity", "Source"), Node("a", "role", "A"),
         Node("b", "role", "B"), Node("t", "resource", "Target")],
        [Edge("s", "a", "assume"), Edge("s", "b", "assume"),
         Edge("a", "t", "read"), Edge("b", "t", "read")],
    )
    with pytest.raises(GraphError, match="Expansion limit exceeded"):
        graph.find_paths("s", "t", max_expansions=1)


def test_unhashable_source_is_reported_as_graph_error() -> None:
    graph = AttackGraph([Node("a", "identity", "A")], [])
    with pytest.raises(GraphError, match="Source node ID"):
        graph.find_paths([], "a")


def test_path_enumeration_is_deterministic() -> None:
    graph = AttackGraph(
        [Node("s", "identity", "Source"), Node("z", "role", "Z"),
         Node("a", "role", "A"), Node("t", "resource", "Target")],
        [Edge("s", "z", "assume"), Edge("z", "t", "read"),
         Edge("s", "a", "assume"), Edge("a", "t", "read")],
    )
    assert [p.nodes for p in graph.find_paths("s", "t")] == [
        ("s", "a", "t"), ("s", "z", "t")
    ]


def test_fixture_rejects_non_object_node(tmp_path) -> None:
    fixture = tmp_path / "bad.json"
    fixture.write_text(json.dumps({"nodes": [None], "edges": []}), encoding="utf-8")
    with pytest.raises(GraphError, match=r"nodes\[0\]"):
        load_graph(fixture)


def test_fixture_requires_edges_array(tmp_path) -> None:
    fixture = tmp_path / "bad.json"
    fixture.write_text(json.dumps({"nodes": []}), encoding="utf-8")
    with pytest.raises(GraphError, match="edges"):
        load_graph(fixture)
