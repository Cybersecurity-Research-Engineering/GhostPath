# GhostPath

AI-assisted attack-path intelligence for cloud, identity, CI/CD, and AI-agent environments. The first implementation is a deterministic, offline graph analyzer; optional AI explanation is not part of the trusted computation path.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
ghostpath --graph graph.json --start user:alice --target resource:secret-store
```

Graph input:

```json
{"nodes":[{"id":"user:alice"},{"id":"role:reader"},{"id":"resource:secret-store"}],"edges":[{"from":"user:alice","to":"role:reader","permission":"assume_role","evidence_ref":"ev-1"},{"from":"role:reader","to":"resource:secret-store","permission":"read_secret","evidence_ref":"ev-2"}]}
```

Use repeated `--target` arguments for multiple targets and `--max-depth` to bound traversal. Graphs are limited by node, edge, input-byte and path-depth caps. Cycles are avoided within each candidate path.

## Safety and limitations

The MVP analyzes only explicit relationships in local JSON. It makes no cloud API calls, network requests, credential operations, permission changes or active validation. A candidate path is a modeled relationship, not proof of compromise. Evidence references are caller-supplied identifiers, not authenticated evidence. AI assistance must never create graph edges or upgrade an unverified path to a confirmed compromise.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready.
