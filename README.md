# GhostPath

**AI-assisted attack-path intelligence for cloud, identity, CI/CD, and AI-agent environments.**

GhostPath is an early-stage defensive security research project. Its first milestone is a deterministic, local analysis engine that enumerates candidate reachability paths from user-supplied graph data. It does not connect to cloud accounts, scan networks, exploit systems, or prove compromise.

## Design principles

- **Deterministic core:** graph facts and paths come only from supplied input.
- **Evidence-aware:** node and relationship evidence identifiers are carried into path output.
- **Bounded analysis:** path depth and result count are explicitly limited.
- **Honest findings:** a candidate path is not a verified vulnerability or proof of compromise.
- **AI is optional:** future AI assistance may explain and prioritize existing evidence, but cannot create graph facts.
- **Safe by default:** no active scanning, exploitation, credential collection, or cloud API access in this milestone.

## Current capability

- Typed nodes for identities, workflows, roles, and resources.
- Directed relationships with evidence identifiers.
- Deterministic simple-path enumeration with cycle avoidance.
- Configurable hop and path limits; exceeding the path limit is an explicit error, not silent truncation.
- JSON fixture loading and text/JSON CLI output.
- Python 3.11+; no runtime dependencies.

## Quick start

Clone the repository and install the development extras:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Analyze the included illustrative fixture:

```bash
ghostpath analyze \
  --input examples/identity-to-storage.json \
  --source developer \
  --target sensitive-storage \
  --max-hops 5
```

For machine-readable output:

```bash
ghostpath analyze \
  --input examples/identity-to-storage.json \
  --source developer \
  --target sensitive-storage \
  --json
```

The example is synthetic and demonstrates graph mechanics only. It is not a real cloud configuration or a claim that the illustrated permissions exist in any environment.

## Fixture format

A fixture contains a `nodes` array and an `edges` array. Each edge is directed from `source` to `target`. Evidence values are caller-supplied identifiers; GhostPath does not independently authenticate or verify them.

```json
{
  "nodes": [
    {"id": "developer", "kind": "identity", "label": "Developer"}
  ],
  "edges": []
}
```

See `examples/identity-to-storage.json` for a complete example.

## Development and validation

```bash
python -m pytest
ruff check .
```

CI runs the test suite and Ruff on Python 3.11 and 3.12. Check the repository's Actions results for the current status; a configured workflow is not itself evidence of a passing run.

## Roadmap

1. Harden the deterministic graph model and fixture/CLI contract.
2. Add normalized identity, permission, resource, and evidence schemas.
3. Add import adapters for selected cloud and CI/CD inventory formats, initially read-only.
4. Add explainable path prioritization with explicit assumptions.
5. Add optional AI-assisted investigation that is constrained to verified input facts.
6. Design any active validation separately, with explicit authorization, human approval, and non-destructive controls.

## Safety and authorization

Use GhostPath only for systems you own or are explicitly authorized to assess. The current MVP analyzes local data only. Do not interpret a path as exploitable without validating every relationship, condition, and control in the actual environment.

## Project status

Early development. Interfaces may change. GhostPath is not production-ready and makes no claim of complete cloud coverage, exploitability detection, or security effectiveness.

## License

No open-source license has been selected yet. Until a license is added, the repository's contents remain subject to the rights of their respective owners.
