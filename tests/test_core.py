from __future__ import annotations

import json

import pytest

from ghostpath.cli import load_graph
from ghostpath.core import AttackGraph, Edge, GraphError, Node


def sample_graph() -> AttackGraph:
    return AttackGraph(
        nodes=[
            Node("developer", "identity", "Developer", ("identity-record",)),
            Node("workflow", "workflow", "Workflow", ("workflow-record",)),
            Node("role", "role", "Cloud role"),
            Node("storage", "resource", "Storage"),
            Node("unrelated", "resource", "Unrelated"),
        ],
        edges=[
            Edge("developer", "workflow", "can_modify", ("workflow-permission",)),
            Edge("workflow", "role", "can_assume", ("trust-policy",)),
            Edge("role", "storage", "can_read", ("resource-policy",)),
            Edge("role", "unrelated", "can_list", ()),
        ],
    )


def test_finds_expected_path_and_evidence() -> None:
    paths = sample_graph().find_paths("developer", "storage")
    assert len(paths) == 1
    assert paths[0].nodes == ("developer", "workflow", "role", "storage")
    assert paths[0].relationships == ("can_modify", "can_assume", "can_read")
    assert paths[0].evidence == (
        "identity-record",
        "workflow-permission",
        "workflow-record",
        "trust-policy",
        "resource-policy",
    )


def test_hop_limit_is_enforced() -> None:
    assert sample_graph().find_paths("developer", "storage", max_hops=2) == []


def test_cycles_do_not_repeat_nodes() -> None:
    graph = AttackGraph(
        [Node("a", "x", "A"), Node("b", "x", "B"), Node("c", "x", "C")],
        [Edge("a", "b", "ab"), Edge("b", "a", "ba"), Edge("b", "c", "bc")],
    )
    assert graph.find_paths("a", "c")[0].nodes == ("a", "b", "c")


def test_unknown_node_is_rejected() -> None:
    with pytest.raises(GraphError, match="Unknown source"):
        sample_graph().find_paths("missing", "storage")


def test_duplicate_nodes_are_rejected() -> None:
    with pytest.raises(GraphError, match="Duplicate node"):
        AttackGraph([Node("x", "a", "X"), Node("x", "b", "X2")], [])


def test_fixture_loads(tmp_path) -> None:
    fixture = {
        "nodes": [{"id": "a", "kind": "identity", "label": "A"},
                  {"id": "b", "kind": "resource", "label": "B"}],
        "edges": [{"source": "a", "target": "b", "relationship": "can_reach"}],
    }
    file_path = tmp_path / "fixture.json"
    file_path.write_text(json.dumps(fixture), encoding="utf-8")
    assert len(load_graph(file_path).find_paths("a", "b")) == 1
