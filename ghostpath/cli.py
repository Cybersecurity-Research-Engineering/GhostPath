"""Command-line interface for local fixture analysis."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ghostpath.core import AttackGraph, Edge, GraphError, Node


def _as_object(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GraphError(f"{context} must be a JSON object")
    return value


def load_graph(path: Path) -> AttackGraph:
    """Load and validate a graph from a JSON fixture."""
    try:
        raw: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise GraphError(f"Could not read graph fixture: {exc}") from exc

    if not isinstance(raw, dict) or not isinstance(raw.get("nodes"), list):
        raise GraphError("Fixture must contain a 'nodes' array and an 'edges' array")
    if not isinstance(raw.get("edges"), list):
        raise GraphError("Fixture must contain an 'edges' array")

    nodes = []
    for index, value in enumerate(raw["nodes"]):
        item = _as_object(value, f"nodes[{index}]")
        evidence = item.get("evidence", [])
        if not isinstance(evidence, list):
            raise GraphError(f"nodes[{index}].evidence must be an array")
        nodes.append(Node(
            id=item.get("id"),
            kind=item.get("kind"),
            label=item.get("label"),
            evidence=tuple(evidence),
        ))

    edges = []
    for index, value in enumerate(raw["edges"]):
        item = _as_object(value, f"edges[{index}]")
        evidence = item.get("evidence", [])
        if not isinstance(evidence, list):
            raise GraphError(f"edges[{index}].evidence must be an array")
        edges.append(Edge(
            source=item.get("source"),
            target=item.get("target"),
            relationship=item.get("relationship"),
            evidence=tuple(evidence),
        ))

    return AttackGraph(nodes, edges)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghostpath",
        description="Analyze candidate paths in a local, user-supplied graph fixture.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze", help="find candidate paths between two nodes")
    analyze.add_argument("--input", required=True, type=Path, help="path to a JSON graph fixture")
    analyze.add_argument("--source", required=True, help="starting node ID")
    analyze.add_argument("--target", required=True, help="target node ID")
    analyze.add_argument("--max-hops", type=int, default=6, help="maximum edges per path (1-64)")
    analyze.add_argument("--max-paths", type=int, default=1000, help="hard result limit")
    analyze.add_argument(
        "--max-expansions", type=int, default=100000, help="hard edge-expansion limit"
    )
    analyze.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        graph = load_graph(args.input)
        paths = graph.find_paths(
            args.source, args.target, max_hops=args.max_hops, max_paths=args.max_paths,
            max_expansions=args.max_expansions,
        )
    except GraphError as exc:
        print(f"ghostpath: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([
            {
                "nodes": list(path.nodes),
                "relationships": list(path.relationships),
                "evidence": list(path.evidence),
                "status": "candidate_path_not_verified_compromise",
            }
            for path in paths
        ], indent=2))
    elif not paths:
        print("No candidate paths found within the configured hop limit.")
    else:
        for index, path in enumerate(paths, start=1):
            print(f"Path {index}: {' -> '.join(path.nodes)}")
            print(f"  Relationships: {' -> '.join(path.relationships)}")
            print(f"  Evidence: {', '.join(path.evidence) if path.evidence else 'not supplied'}")
            print("  Status: candidate path; not proof of compromise")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
