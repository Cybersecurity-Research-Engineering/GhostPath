from __future__ import annotations
import argparse, json, sys
from collections import deque
from pathlib import Path

MAX_BYTES = 5_000_000
MAX_NODES = 20_000
MAX_EDGES = 100_000
MAX_DEPTH = 32
MAX_EXPANSIONS = 100_000
MAX_QUEUED = 100_000
MAX_PATHS = 1_000

def load(path):
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds 5 MB")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result
    obj = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=lambda token: (_ for _ in ()).throw(ValueError(f"invalid number: {token}")),
    )
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: expected object")
    return obj

def analyze(graph, start, targets, max_depth=8):
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError("nodes and edges must be arrays")
    if len(nodes) > MAX_NODES or len(edges) > MAX_EDGES:
        raise ValueError("graph exceeds configured size limits")
    if not isinstance(start, str) or not start or not isinstance(targets, list) or not targets:
        raise ValueError("start and targets must be non-empty")
    if any(not isinstance(target, str) or not target for target in targets):
        raise ValueError("targets must contain non-empty strings")
    if len(set(targets)) != len(targets):
        raise ValueError("duplicate targets are not allowed")
    if not 1 <= max_depth <= MAX_DEPTH:
        raise ValueError(f"max_depth must be between 1 and {MAX_DEPTH}")
    ids = set()
    for index, node in enumerate(nodes):
        if not isinstance(node, dict) or not isinstance(node.get("id"), str) or not node["id"]:
            raise ValueError(f"nodes[{index}] requires id")
        if node["id"] in ids:
            raise ValueError(f"duplicate node id: {node['id']}")
        ids.add(node["id"])
    if start not in ids or any(target not in ids for target in targets):
        raise ValueError("start and every target must exist in nodes")
    adjacency = {node_id: [] for node_id in ids}
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict) or not isinstance(edge.get("from"), str) or not isinstance(edge.get("to"), str):
            raise ValueError(f"edges[{index}] requires from/to")
        if edge["from"] not in ids or edge["to"] not in ids:
            raise ValueError(f"edges[{index}] references unknown node")
        if not isinstance(edge.get("permission"), str) or not edge["permission"]:
            raise ValueError(f"edges[{index}] requires permission label")
        evidence_ref = edge.get("evidence_ref")
        if evidence_ref is not None and (not isinstance(evidence_ref, str) or not evidence_ref):
            raise ValueError(f"edges[{index}].evidence_ref must be non-empty text when supplied")
        adjacency[edge["from"]].append(edge)
    for outgoing in adjacency.values():
        outgoing.sort(key=lambda edge: (edge["to"], edge["permission"], edge.get("evidence_ref") or ""))
    target_set = set(targets)
    found = []
    queue = deque([(start, [start], [])])
    expansions = 0
    truncated = False
    while queue:
        current, path, proof = queue.popleft()
        if current in target_set and current != start:
            found.append({
                "nodes": path,
                "edges": proof,
                "evidence_complete": all(edge.get("evidence_ref") for edge in proof),
            })
            if len(found) >= MAX_PATHS:
                truncated = bool(queue)
                break
            continue
        if len(proof) >= max_depth:
            continue
        for edge in adjacency[current]:
            expansions += 1
            if expansions > MAX_EXPANSIONS or len(queue) >= MAX_QUEUED:
                truncated = True
                break
            next_node = edge["to"]
            if next_node not in path:
                queue.append((
                    next_node,
                    path + [next_node],
                    proof + [{
                        "from": current,
                        "to": next_node,
                        "permission": edge["permission"],
                        "evidence_ref": edge.get("evidence_ref"),
                    }],
                ))
        if truncated:
            break
    return {
        "schema_version": "1.0",
        "mode": "offline_explicit_relationships_only",
        "network_activity": False,
        "start": start,
        "targets": targets,
        "max_depth": max_depth,
        "candidate_paths": found,
        "truncated": truncated,
        "resource_limits": {
            "max_expansions": MAX_EXPANSIONS,
            "max_queued_states": MAX_QUEUED,
            "max_paths": MAX_PATHS,
        },
        "limitations": [
            "A graph path is a modeled permission relationship, not proof of compromise or exploitability.",
            "Only supplied edges are considered; missing data can hide paths.",
            "Evidence references are identifiers supplied by the input and are not authenticated by GhostPath.",
            "A truncated result is incomplete and must not be treated as an exhaustive path search.",
        ],
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--target", action="append", required=True)
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        output = json.dumps(analyze(load(args.graph), args.start, args.target, args.max_depth), indent=2, sort_keys=True) + "\n"
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ghostpath: refused: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
