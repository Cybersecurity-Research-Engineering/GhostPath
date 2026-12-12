# Safety model

## Current behavior

The current MVP reads a local JSON file and performs in-memory graph analysis. It does not make network requests, authenticate to cloud providers, scan targets, collect credentials, execute commands on assessed systems, or attempt exploitation.

## Interpretation

A reported path is a **candidate reachability chain** derived from caller-supplied relationships. It is not evidence that:
- every permission is currently effective;
- conditional policies, boundaries, network controls, or runtime constraints were evaluated;
- a principal can actually assume a role or access a resource;
- an attacker has compromised any identity; or
- a vulnerability has been verified.

## Authorization

Use GhostPath only with data from systems you own or are explicitly authorized to assess. The initial local fixture mode does not require target access.

## Future active validation

Any future active validation feature requires a separate design review. At minimum it must include explicit scope and authorization, dry-run defaults, non-destructive checks, human approval, rate limits, audit logs, and a reliable stop mechanism. It must not be introduced as an implicit side effect of path analysis.

## Reporting

Reports should preserve evidence identifiers and label assumptions. Never describe a candidate path as a confirmed compromise or exploitable vulnerability without independent validation.
