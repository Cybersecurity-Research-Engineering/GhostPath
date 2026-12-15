# GhostPath

Evidence-backed offline identity permission-path analysis for cloud, infrastructure and service identities. The trusted computation is deterministic graph traversal; AI-assisted explanation is not part of the authorization or path-verification boundary.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
ghostpath --graph graph.json --start user:alice --target resource:secret-store
```

Graph input:

```json
{
  "nodes": [
    {"id": "user:alice", "kind": "human", "label": "Alice"},
    {"id": "role:reader", "kind": "role", "label": "Read-only role"},
    {"id": "resource:secret-store", "kind": "cloud_resource", "label": "Secret store"}
  ],
  "edges": [
    {
      "from": "user:alice",
      "to": "role:reader",
      "permission": "assume_role",
      "evidence_ref": "ev-1"
    },
    {
      "from": "role:reader",
      "to": "resource:secret-store",
      "permission": "read_secret",
      "evidence_ref": "ev-2"
    }
  ],
  "evidence": [
    {
      "evidence_id": "ev-1",
      "source": "cloud-audit://account/events/1",
      "observed_at": "2026-12-15T08:00:00Z",
      "sha256": "<SHA-256 of the evidence bytes>",
      "content": "user may assume role"
    },
    {
      "evidence_id": "ev-2",
      "source": "cloud-policy://account/roles/reader",
      "observed_at": "2026-12-15T08:00:00Z",
      "sha256": "<SHA-256 of the evidence bytes>",
      "content": "role has read secret permission"
    }
  ]
}
```

The digest placeholders above are illustrative; replace them with real SHA-256 digests of the UTF-8 content strings or supply a digest-only record. An edge must reference a registered evidence ID. Duplicate IDs, unknown references, invalid timestamps, malformed hashes and content/hash mismatches are rejected. Inline evidence content is used only for digest verification and is not copied into the output report.

Use repeated `--target` arguments for multiple targets and `--max-depth` to bound traversal. Input, nodes, edges, evidence records, queue growth, path expansions, depth and result counts are capped. Cycles are avoided within each candidate path.

## Evidence states

- `content_verified`: inline evidence content was supplied and its UTF-8 SHA-256 matched the declared digest.
- `digest_declared_not_content_verified`: evidence metadata contains a digest, but the referenced bytes were not supplied to GhostPath.
- A path is marked `evidence_complete: true` only when every edge is backed by content-verified evidence.

A matching digest proves only that supplied bytes match the digest. It does not prove source authenticity, completeness, truthfulness or effective permission enforcement. Evidence IDs are registry references, not cryptographic signatures or trusted storage.

## Safety and limitations

The MVP analyzes only explicit directed relationships in local JSON. It makes no cloud API calls, network requests, credential operations, permission changes or active validation. It does not infer edges from naming similarity, identity attributes or AI output. A candidate path is a modeled permission relationship, not proof of effective access, exploitability or compromise. A truncated result is incomplete and must not be treated as exhaustive.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready or independently security-reviewed.
