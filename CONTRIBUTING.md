# Contributing

Thanks for helping improve GhostPath.

## Development setup

GhostPath requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
ruff check .
```

## Engineering principles

- Keep the analysis core deterministic and independently testable.
- Every relationship must have an identifiable source or be explicitly marked as unsubstantiated input.
- Never let AI-generated explanations create graph facts.
- Distinguish candidate paths from validated findings.
- Prefer small, reviewable changes with tests.
- Do not introduce active scanning or validation without an explicit safety design and authorization model.

## Pull requests

Describe the problem, the behavior change, the evidence model, and the tests performed. Avoid unsupported claims about coverage or security effectiveness.
