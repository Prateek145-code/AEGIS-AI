# Architecture

```mermaid
flowchart LR
  A[Browser] --> B[FastAPI]
  B --> C[Session / tenant authorization]
  C --> D[Rules + PII masking]
  D --> E[Policy decision]
  E --> F[Authorized clean retrieval]
  F --> G[Local extractive provider]
  E --> H[Sanitized event metadata]
  G --> H
  H --> I[SQLite]
  I --> J[WebSocket + analytics]
```

The gateway only returns a local deterministic acceptance message, never an upstream model response. Retrieval uses keyword overlap on authorized clean documents. Production migration requires a real input/output firewall, pgvector tenant filters, PostgreSQL RLS, external authorization policy evaluation, secure model isolation and independent verification.
