# AEGIS AI — Intelligent LLM Security Gateway
**Secure Every Prompt. Protect Every Response.**

A runnable local exhibition baseline implementing the main defensive workflows from the master specification. The dark interface takes inspiration from the provided reference: blue radial particle artwork, a holographic shield, restrained typography, navy gradients, and repeated visual motifs throughout the console. Original procedural art; no customer logos or fabricated adoption claims.

## Quick start
Requires Python 3.13 (tested). No paid API or downloaded model needed. From this directory:

```sh
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r backend/requirements.txt
# Linux/macOS
AEGIS_DEMO=1 python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
# Windows PowerShell: $env:AEGIS_DEMO='1'; python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Choose Launch Security Console, then Enter exhibition demo. Select a role and fictional organization. Swagger: http://127.0.0.1:8000/docs. The demo is off by default; never enable demo login on a public server. Data persists in `aegis.db`; for a fresh disposable demo use a new `AEGIS_DB` path. Do not delete a real database to reset demo data.

## Features
- Landing page and 17 console destinations with shared visual language; animated canvas shield, responsive layout, keyboard command search.
- FastAPI REST and WebSocket service; Argon2 login, hashed expiring session tokens, tenant-scoped role checks.
- Local rules detect selected synthetic injection/jailbreak patterns. Configurable decision thresholds and basic per-user inspection-event rate limit.
- Pattern-based PII redaction; no original prompts in event logs. Detection is incomplete and pattern matches are not identity validation.
- PDF/TXT/Markdown ingestion, SHA-256 hashes, quarantine, role-filtered document vault, keyword-based local extractive retrieval with citations.
- Two synthetic tenants, four demo roles, live event stream, analytics and CSV export, guided ten-stage exhibition.

## Architecture and storage
Browser HTML/CSS/JavaScript → FastAPI → session auth → tenant policy → rule inspection/PII → authorized clean-document retrieval → deterministic provider → sanitized event metadata in SQLite → WebSocket/analytics. See `docs/ARCHITECTURE.md` and `docs/SECURITY.md`.

Tables: users, sessions, documents, events, policies, policy_history. SQLite is a local fallback, not the requested PostgreSQL/pgvector design. Tenant filters and role checks are applied in backend code; there is no database RLS or OPA runtime.

## Tests and measurements
```sh
python -m pip install pytest==9.0.2 httpx==0.28.1
python -m pytest -q tests
python scripts/benchmark.py
```
Nine API/unit integration tests passed in the build environment. JavaScript syntax and Python compilation passed. Browser smoke script is included, but Chromium navigation was blocked by the environment's administrator policy, so browser tests and screenshots are unverified. Docker was unavailable and Docker build was not executed. The synthetic timing/decision benchmark is in `docs/synthetic-benchmark.json`; its ten hand-authored cases are not a representative evaluation and include a false positive. The console deliberately displays model evaluation as Not Measured.

## Docker (configuration supplied, not tested here)
Copy `.env.example` to `.env`, set `AEGIS_DEMO=1` for an isolated demo, then run `docker compose up --build`. Open http://127.0.0.1:8000. To create a local administrator with demo off, set `AEGIS_ADMIN_EMAIL` and a strong `AEGIS_ADMIN_PASSWORD` (at least 12 characters) before startup. Remove the bootstrap password from environment configuration after creation. Do not deploy this fallback as a public production service.

## Known limitations / target-stack gaps
The available environment supported Python and browser JavaScript without installing external frontend dependencies. This build deliberately uses vanilla browser JS/CSS/canvas instead of Next.js/React/Tailwind/shadcn/Three.js, and SQLite instead of PostgreSQL/pgvector/Redis/OPA. No Transformers, ONNX, embeddings, Presidio, external model integration, response classifier, registration, full permission CRUD, Alembic, Nginx, or production-grade distributed security is implemented. Some advanced UI controls (autoplay, full evaluation interface, light theme, drag-to-reorder, etc.) are not included. PDF extraction is bounded by input size/pages but not sandboxed against resource-exhaustion attacks. No claim of production readiness or comprehensive attack prevention. Use synthetic data only. See security documentation for migration priorities.
