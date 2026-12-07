# goclaw-core

Sovereign Deterministic Agent Gateway.

goclaw-core is a deterministic, auditable core for multi-agent orchestration. It combines a native Model Context Protocol (MCP) gateway, a Postgres memory engine that supersedes facts instead of deleting them, and a double-entry accounting specification whose invariants are enforced by the database.

Status: early public core. This repository currently ships the architecture overview, environment template, and local Postgres setup. Source modules and specifications are published incrementally; see Roadmap.

## Vision

Agents should act only on state they can explain. goclaw-core is built around three commitments:

1. Sovereignty: data and keys stay under the operator's control. Local-first Postgres, no mandatory hosted service.
2. Determinism: the same input and state produce the same outcome. Idempotency keys are hashed from canonical fields.
3. Auditability: every write is recorded. Corrections are made by superseding or reversing, never by silent overwrite or physical deletion.

## Architecture

```
+------------------------------------------------------------------+
|                        MCP clients / agents                      |
|           (streamable HTTP or SSE, Model Context Protocol)       |
+----------------------------------+-------------------------------+
                                   |
+----------------------------------v-------------------------------+
|                         Gateway core                             |
|  +-----------------+   +------------------+   +----------------+  |
|  | Atoms framework |-->|   Event mesh     |-->| Mesh registry  |  |
|  | (bounded units) |   | (domain events)  |   | (routing)      |  |
|  +-----------------+   +------------------+   +----------------+  |
+----------------------------------+-------------------------------+
                                   |
+----------------------------------v-------------------------------+
|                       Postgres 18 + pgvector                     |
|  +-----------------------+   +----------------------------------+ |
|  | Memory Supersede      |   | Accounting ledger                | |
|  | RFC-MEM-01            |   | SPEC-ACC-02                      | |
|  | pgvector, RLS,        |   | balanced journal, append-only,   | |
|  | audit log, no hard    |   | idempotency by request hash      | |
|  | delete                |   |                                  | |
|  +-----------------------+   +----------------------------------+ |
+------------------------------------------------------------------+
```

## Components

### Native MCP gateway

The gateway exposes agent tools over the Model Context Protocol using streamable HTTP and SSE transports. Tool calls are dispatched through the mesh registry to bounded atoms, so each capability has a single owner and an explicit contract.

### Atoms framework

An atom is a small unit with one responsibility, a typed input, and a deterministic result. Atoms are the unit of review, testing, and replacement.

### Event mesh and registry

Domain events are published on the event mesh. The mesh registry maps event types and tool names to handlers, so new capabilities register without changing callers.

### Memory Supersede Engine (RFC-MEM-01)

Memory is stored in Postgres with pgvector embeddings. A new fact for the same subject key supersedes the previous fact: the old row is closed with valid_to and linked through superseded_by. Only one row per subject is active at a time, enforced by a partial unique index. Row-level security isolates tenants, every mutation is written to an audit log, and rows are never physically deleted. Erasure is done by key destruction, which is a two-step state machine.

### Double-entry accounting (SPEC-ACC-02)

Money is stored as integer minor units. Each journal entry must balance per currency, enforced by a deferred constraint trigger at commit. Journal tables are append-only. Tax postings are a strict subset of internal postings, and the database rejects tax lines that reference ineligible source documents. Idempotency keys are SHA-256 hashes of canonical fields prefixed with the source type, and reuse with a different request hash is rejected.

## Getting started

Requirements: Docker with Compose, and Python 3.11 or newer for the gateway.

```
cp .env.example .env
# edit .env and set POSTGRES_PASSWORD to a local-only value
docker compose up -d postgres
```

Check that the database is ready and that the pgvector extension is available:

```
docker compose exec postgres psql -U goclaw_app -d goclaw_core -c "CREATE EXTENSION IF NOT EXISTS vector; SELECT extversion FROM pg_extension WHERE extname = 'vector';"
```

## Configuration

All settings are read from environment variables. See .env.example for the full list. No secret is stored in this repository. Use local .env files, a secrets manager, or your platform's secret store.

## Roadmap

- Publish RFC-MEM-01 DDL and its test plan.
- Publish SPEC-ACC-02 as a versioned specification document.
- Publish gateway core modules (atoms, event mesh, mesh registry, database layer).
- Add a test suite and CI.

## Contributing

Issues and design discussion are welcome. Please do not open a pull request that includes credentials, personal data, or tenant-specific identifiers.

## License

MIT. See LICENSE. Copyright (c) 2026 Tang Duc Tri.
