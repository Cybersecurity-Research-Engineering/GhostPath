# Architecture (MVP)

## Scope

The MVP is a local, deterministic graph-analysis library and CLI. It accepts a caller-supplied JSON fixture and reports simple directed paths between two node IDs. It has no cloud credentials, network discovery, provider SDKs, exploit modules, or LLM dependency.

## Data model

- **Node**: stable caller-defined ID, kind, human-readable label, and zero or more evidence identifiers.
- **Edge**: directed source and target node IDs, a relationship label, and zero or more evidence identifiers.
- **AttackPath**: ordered node IDs, ordered relationship labels, and de-duplicated evidence identifiers collected along the path.

An edge means only that the input asserts the relationship. GhostPath does not establish whether the assertion is true, current, complete, or exploitable.

## Analysis

The engine performs deterministic depth-first enumeration of simple paths. A simple path cannot visit the same node twice. Adjacency lists are sorted to make traversal reproducible.

Three limits bound work:

- `max_hops`: maximum number of edges in a returned path (1–64).
- `max_paths`: maximum number of results (default 1,000).
- `max_expansions`: maximum number of outgoing edges examined (default 100,000).

When a result or expansion limit is exceeded, analysis raises an explicit error. It does not silently return a partial list as if it were complete.

## Evidence semantics

Evidence identifiers are opaque references supplied by the fixture author. They are not fetched, authenticated, or independently verified. Evidence provenance, collection time, source integrity, and confidence scoring are future schema concerns.

## Extension points

Future importers should normalize provider-specific observations into the same explicit node/edge model. Provider adapters must preserve source provenance and timestamps. Any future AI layer may summarize and prioritize these records but must not create or modify graph facts.
