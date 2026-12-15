from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

MAX_BYTES = 5_000_000
MAX_NODES = 20_000
MAX_EDGES = 100_000
MAX_EVIDENCE = 50_000
MAX_DEPTH = 32
MAX_EXPANSIONS = 100_000
MAX_QUEUED = 100_000
MAX_PATHS = 1_000
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path) -> dict[str, Any]:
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
        parse_constant=reject_json_constant,
    )
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: expected JSON object")
    return obj


def _text(value: Any, field: str, limit: int = 2048) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field} must be non-empty text of at most {limit} characters")
    return value.strip()


def _evidence_registry(records: Any) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(records, list):
        raise ValueError("evidence must be an array")
    if len(records) > MAX_EVIDENCE:
        raise ValueError(f"evidence exceeds {MAX_EVIDENCE} records")
    registry: dict[str, dict[str, Any]] = {}
    output: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"evidence[{index}] must be an object")
        evidence_id = _text(record.get("evidence_id"), f"evidence[{index}].evidence_id", 128)
        if evidence_id in registry:
            raise ValueError(f"duplicate evidence_id: {evidence_id}")
        source = _text(record.get("source"), f"evidence[{index}].source", 512)
        observed_at = _text(record.get("observed_at"), f"evidence[{index}].observed_at", 64)
        try:
            parsed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"evidence[{index}].observed_at must be ISO 8601") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError(f"evidence[{index}].observed_at must include a timezone")
        digest = record.get("sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ValueError(f"evidence[{index}].sha256 must be 64 hexadecimal characters")
        digest = digest.lower()
        content = record.get("content")
        if content is not None:
            if not isinstance(content, str):
                raise ValueError(f"evidence[{index}].content must be text")
            actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if actual != digest:
                raise ValueError(f"evidence[{index}] content does not match SHA-256")
            integrity = "content_verified"
        else:
            integrity = "digest_declared_not_content_verified"
        item = {
            "evidence_id": evidence_id,
            "source": source,
            "observed_at": parsed.isoformat(),
            "sha256": digest,
            "integrity": integrity,
        }
        if "source_locator" in record:
            item["source_locator"] = _text(record["source_locator"], f"evidence[{index}].source_locator", 2048)
        registry[evidence_id] = item
        output.append(item)
    output.sort(key=lambda item: item["evidence_id"])
    return registry, output


def analyze(graph: dict[str, Any], start: str, targets: list[str], max_depth: int = 8) -> dict[str, Any]:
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
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= MAX_DEPTH:
        raise ValueError(f"max_depth must be between 1 and {MAX_DEPTH}")

    evidence_by_id, evidence_output = _evidence_registry(graph.get("evidence", []))
    ids: set[str] = set()
    node_kinds: dict[str, str] = {}
    normalized_nodes: list[dict[str, str]] = []
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise ValueError(f"nodes[{index}] must be an object")
        node_id = _text(node.get("id"), f"nodes[{index}].id", 512)
        if node_id in ids:
            raise ValueError(f"duplicate node id: {node_id}")
        ids.add(node_id)
        kind = node.get("kind", "unknown")
        if not isinstance(kind, str) or not kind.strip():
            raise ValueError(f"nodes[{index}].kind must be non-empty text")
        label = node.get("label", node_id)
        if not isinstance(label, str) or not label.strip():
            raise ValueError(f"nodes[{index}].label must be non-empty text")
        node_kinds[node_id] = kind
        normalized_nodes.append({"id": node_id, "kind": kind, "label": label.strip()})

    if start not in ids or any(target not in ids for target in targets):
        raise ValueError("start and every target must exist in nodes")

    adjacency: dict[str, list[dict[str, Any]]] = {node_id: [] for node_id in ids}
    normalized_edges = []
    seen_edges = set()
    for index, edge in enumerate(edges):
        if not isinstance(edge, dict):
            raise ValueError(f"edges[{index}] must be an object")
        source = _text(edge.get("from"), f"edges[{index}].from", 512)
        target = _text(edge.get("to"), f"edges[{index}].to", 512)
        if source not in ids or target not in ids:
            raise ValueError(f"edges[{index}] references unknown node")
        permission = _text(edge.get("permission"), f"edges[{index}].permission", 256)
        evidence_ref = _text(edge.get("evidence_ref"), f"edges[{index}].evidence_ref", 128)
        if evidence_ref not in evidence_by_id:
            raise ValueError(f"edges[{index}] references unknown evidence_id {evidence_ref!r}")
        key = (source, target, permission, evidence_ref)
        if key in seen_edges:
            raise ValueError(f"duplicate relationship edge at index {index}")
        seen_edges.add(key)
        normalized = {
            "from": source,
            "to": target,
            "permission": permission,
            "evidence_ref": evidence_ref,
            "evidence_state": evidence_by_id[evidence_ref]["integrity"],
        }
        adjacency[source].append(normalized)
        normalized_edges.append(normalized)

    for outgoing in adjacency.values():
        outgoing.sort(key=lambda edge: (edge["to"], edge["permission"], edge["evidence_ref"]))

    target_set = set(targets)
    found = []
    queue = deque([(start, [start], [])])
    expansions = 0
    truncated = False
    while queue:
        current, path, proof = queue.popleft()
        if current in target_set and current != start:
            evidence_complete = all(
                edge["evidence_state"] == "content_verified" for edge in proof
            )
            found.append({
                "nodes": path,
                "edges": proof,
                "evidence_complete": evidence_complete,
                "evidence_references_present": True,
                "interpretation": "modeled_permission_path_not_proof_of_compromise",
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
                queue.append((next_node, path + [next_node], proof + [edge]))
        if truncated:
            break

    return {
        "schema_version": "1.1",
        "mode": "offline_explicit_relationships_only",
        "network_activity": False,
        "start": start,
        "targets": targets,
        "max_depth": max_depth,
        "nodes": sorted(normalized_nodes, key=lambda item: item["id"]),
        "relationships": sorted(
            normalized_edges,
            key=lambda item: (item["from"], item["to"], item["permission"], item["evidence_ref"]),
        ),
        "evidence": evidence_output,
        "candidate_paths": found,
        "truncated": truncated,
        "resource_limits": {
            "max_expansions": MAX_EXPANSIONS,
            "max_queued_states": MAX_QUEUED,
            "max_paths": MAX_PATHS,
        },
        "summary": {
            "nodes": len(normalized_nodes),
            "relationships": len(normalized_edges),
            "evidence_records": len(evidence_output),
            "content_verified_evidence": sum(
                item["integrity"] == "content_verified" for item in evidence_output
            ),
            "candidate_paths": len(found),
        },
        "limitations": [
            "Only supplied directed relationships are considered; no edges are inferred.",
            "Every relationship must reference a registered evidence record.",
            "Digest-only evidence is not content-verified; include evidence.content to verify the supplied bytes against its digest.",
            "A verified digest proves input integrity, not truthfulness of the source or the permission claim.",
            "A modeled path is not proof of effective access, exploitability or compromise.",
            "A truncated result is incomplete and must not be treated as exhaustive.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--target", action="append", required=True)
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        if args.out and Path(args.out).resolve() == Path(args.graph).resolve():
            raise ValueError("--out must not overwrite the graph input")
        output = json.dumps(
            analyze(load(args.graph), args.start, args.target, args.max_depth),
            indent=2,
            sort_keys=True,
        ) + "\n"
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
