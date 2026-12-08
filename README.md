# SecurityCheck

SecurityCheck is an authorization-first application security assessment platform. It helps owners and explicitly authorized testers assess web applications, APIs, source repositories, and deployment configurations, then produces transparent findings and a reproducible security score.

> **Safety boundary:** Only assess assets you own or have explicit written permission to test. Active testing is allowlisted, rate-limited, logged, and restricted to approved targets. No stealth, persistence, credential theft, destructive testing, or denial-of-service features.

## Product goals

- Build a catalogue of 1,000+ distinct, traceable security checks across web, API, code, cloud/configuration, dependency, and operational security.
- Provide evidence-backed findings with severity, confidence, affected asset, reproduction guidance, and remediation.
- Calculate a transparent score from completed checks and risk-weighted findings. Never interpret untested checks as passes.
- Support safe passive checks by default and separately gated, low-impact active checks.
- Export reports and track security posture over time.

## Initial stack

- Backend: Python 3.12+, FastAPI, Pydantic
- Persistence: SQLite for local development; PostgreSQL for production
- Frontend: React + TypeScript (planned)
- Worker: isolated scanner jobs with strict timeouts and resource limits
- Tests: pytest

## Repository structure

```
.
├── README.md
├── pyproject.toml
├── .gitignore
├── .env.example
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── models.py
│   ├── scoring.py
│   ├── catalogue.py
│   └── scanner.py
└── tests/
    ├── test_api.py
    └── test_scoring.py
```

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
uvicorn app.main:app --reload
```

Open `/docs` for the API and `/health` for a health check.

## Assessment lifecycle

1. Register an asset and verify control or record authorization.
2. Normalize scope: exact hostnames, schemes, ports, path prefixes, and exclusions.
3. Select passive checks or explicitly approved safe active checks.
4. Execute checks in an isolated, resource-limited worker.
5. Store per-check outcomes and evidence.
6. Calculate score using only applicable, completed checks; show coverage and unknowns.
7. Generate a report with prioritized fixes and rescan history.

## Score model

The score is an estimate of assessed security posture, not a certification or guarantee. Findings carry risk weights. The dashboard must display coverage, untested checks, exclusions, and score methodology beside the score. A result with insufficient coverage is marked **incomplete**, not presented as a definitive grade.

## Development status

This repository currently contains the first API and catalogue foundation. The 1,000-check catalogue is a staged product goal; checks are only counted as implemented when they have executable logic and tests. See `/api/v1/catalogue` for current catalogue size.
