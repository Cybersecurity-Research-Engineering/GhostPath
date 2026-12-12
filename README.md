# GhostPath

AI-assisted attack-path intelligence for cloud, identity, CI/CD, and AI-agent environments.

GhostPath is an early-stage defensive security research project for authorized assessments. It models relationships between human and machine identities, cloud permissions, developer workflows, and resources to help security teams understand potential compromise paths.

## Core design principle

A deterministic analysis engine establishes facts, relationships, and candidate paths. Optional AI assistance may explain and prioritize evidence, but must never invent relationships or present a theoretical path as a verified compromise.

## Initial scope

The first milestone focuses on local, evidence-backed identity and cloud attack-path analysis. CI/CD and AI-agent permission mapping are planned extensions.

## Safety

Use GhostPath only on systems you own or are explicitly authorized to assess. The initial design is passive-analysis-first. Any active validation must be explicitly configured, non-destructive, and subject to human approval.

## Planned architecture

- Identity and permission data models
- Cloud resource and relationship mapping
- Deterministic attack-graph construction
- Bounded path analysis and prioritization
- Evidence-backed reporting
- Optional AI-assisted explanation and investigation

## Development

The initial implementation is planned in Python with a CLI-first workflow. The deterministic core will not require an LLM or external AI service.

## Project status

Early development. Interfaces and commands are not yet stable. No production-readiness or security-effectiveness claims are made.

## License

No license has been selected yet. Until one is added, all rights are reserved by the repository owner.