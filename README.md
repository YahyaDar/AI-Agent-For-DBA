# AI-Agent-For-DBA (`pgAgent`): Autonomous & Copilot DBA for PostgreSQL

**AI-Agent-For-DBA** (`pgagent`) is a deterministic, safety-first PostgreSQL health monitoring, autonomous healing, RAG-backed incident memory, and on-demand AI DBA copilot system.

Designed around strict operational guardrails, `pgAgent` separates **deterministic automated remediation** from **LLM-assisted root-cause analysis**, ensuring predictable, auditable actions on production-like PostgreSQL 17 topologies.

---

## Key Architectural Principles

* **Deterministic Policy Engine ([ADR-0001](docs/adr/0001-deterministic-policy-engine.md)):** Routine remediation decisions are driven by a strictly typed, code-only policy engine (`pgagent.policy`) rather than non-deterministic LLM outputs. Every SQL execution is rendered from fixed templates and validated via `pglast` AST checks.
* **Dual-Database Isolation ([ADR-0002](docs/adr/0002-dual-database-target-store-split.md)):** Operational state, immutable audit trails (`agent.audit`), diagnosis traces (`agent.diagnoses`), `pgvector` runbooks (`agent.kb_chunks`), and **Incident Memory** (`agent.incidents`) are isolated in `appdb` (`agent_store`), separate from the monitored target cluster `bluebox` (`agent_ro`, `agent_exec`).
* **Immediate Escalation & On-Demand Copilot ([ADR-0003](docs/adr/0003-immediate-escalation-on-demand-copilot.md)):** High-risk anomalies or blocked policy preconditions immediately emit an **Escalation Alert** without blocking the Healer loop on LLM calls, paired with an on-demand **Advisory Copilot** (`pgagent.copilot` & `pgagent.rag`) using **Self-Consistency Voting** and a **Critic** verifier.
* **Least-Privilege Remediation ([ADR-0004](docs/adr/0004-security-definer-autovacuum-tuning.md)):** Privileged operations like per-table `autovacuum` tuning are encapsulated behind audited `SECURITY DEFINER` database functions rather than granting superuser roles to the agent.
* **Precondition Safety Gates ([ADR-0005](docs/adr/0005-policy-preconditions-escalate-on-gate-block.md)):** Automated actions pass through strict safety gates (Vacuum Futility, XID emergency ceiling, Load Gate, size limits, allowlists, rate limits, and cooldowns).

---

## Capabilities Implemented

* **15 PostgreSQL Anomaly Detectors (`src/pgagent/checks/`):**
  * **Low-risk autonomous:** `table_bloat` (`vacuum_table`), `stale_stats` (`analyze_table`).
  * **Medium-risk guarded autonomous:** `idle_in_txn` (`terminate_backend`), `xid_wraparound` (`vacuum_freeze`), `index_bloat` (`reindex_concurrently`), `conn_exhaustion` (`terminate_idle_conn`), `runaway_query` (`cancel_backend`), `autovacuum_lag` (`tune_autovacuum` / `reset_autovacuum`).
  * **High-risk escalate-only:** `lock_wait` (transitive root-blocker resolution), `replication_lag`, `inactive_replication_slot`, `prepared_xact`, `sequence_exhaustion`, `deadlock`, `index_waste`.
* **Agent Store RAG & Incident Memory (`src/pgagent/rag/`):** `pgvector` HNSW knowledge base (`kb_chunks`) + human-confirmed **Incident Memory** (`incidents`) wrapped as untrusted data context (`<untrusted_data>`).
* **On-Demand Advisory Copilot (`src/pgagent/copilot/`):** Live read-only `bluebox` telemetry snapshot + `EXPLAIN` (never `ANALYZE`) + RAG retrieval + Self-Consistency Voting + Critic validation + deterministic offline fallback when no LLM key is configured.
* **FastAPI Service (`src/pgagent/api/`):** HTTP endpoints for `/health`, `/audit`, `/escalations` (live-enriched), `/diagnose`, and `/incidents/confirm`.

---

## Repository Structure

```text
├── docker/                 # Multi-node PostgreSQL 17 lab (Primary + Streaming Replica)
├── docs/
│   ├── adr/                # Architecture Decision Records (0001–0005)
│   ├── agents/             # Domain context, triage labels, and issue-tracker workflows
│   ├── images/             # Walkthrough screenshots
│   ├── architecture.md     # System design & role least-privilege matrix
│   ├── policies.md         # Authoritative Policy Engine & detector reference
│   └── walkthrough.md      # End-to-end lab, CLI & API walkthrough with screenshots
├── scenarios/              # Reproducible failure & chaos injection scenarios + catalog
├── scripts/                # Lab provisioning, setup.sql, calibration, and verification
├── src/pgagent/
│   ├── api/                # FastAPI service (/health, /audit, /escalations, /diagnose, /incidents/confirm)
│   ├── audit/              # Immutable audit trail & escalation queries (appdb.agent.audit)
│   ├── checks/             # Read-only PostgreSQL catalog & health probes
│   ├── copilot/            # On-demand Advisory Copilot (voting, critic, OpenRouter client)
│   ├── executor/           # Guarded remediation runners, Victim Records, post-conditions
│   ├── policy/             # Deterministic policy catalog & evaluation engine
│   ├── rag/                # pgvector knowledge base & Incident Memory retrieval
│   ├── tools/              # Low-level DB connection & PG inspection utilities
│   ├── cli.py              # CLI entrypoint (check, once, run, audit, escalations, diagnose, seed-kb, reset-autovacuum)
│   └── healer.py           # Main observe-decide-act-audit control loop
├── tests/                  # Unit, guard, adversarial, RAG, Copilot, API, and live lab tests
└── workload/               # Continuous traffic generators (steady, churn, chaos)
```

---

## Quickstart & Local Lab

### Prerequisites
* Python `>= 3.12` (managed via [`uv`](https://docs.astral.sh/uv/))
* Docker & Docker Compose

### 1. Environment & Dependencies
```bash
cp .env.example .env
uv sync
```

### 2. Spin Up the PostgreSQL Primary/Replica Lab
```bash
docker compose up -d --build
docker compose exec -T primary psql -U postgres -v ON_ERROR_STOP=1 < scripts/setup.sql
uv run python -m pgagent.cli seed-kb
# Or run a full clean rebuild from scratch:
bash scripts/lab_rebuild.sh
```

### 3. Run the CLI, Scenarios & API
```bash
# Read-only health inspection
uv run pgagent check

# Inject a fault scenario and run one healer cycle
uv run python -m scenarios.run bloat inject
uv run pgagent once

# Inspect audit records and open escalations
uv run pgagent audit -n 20
uv run pgagent escalations -n 20

# Run on-demand Advisory Copilot diagnosis
uv run pgagent diagnose --finding-id <uuid>
uv run pgagent diagnose "Why is replication lag increasing?"

# Start the FastAPI service (Swagger UI at http://127.0.0.1:8000/docs)
uv run uvicorn pgagent.api.app:app --host 127.0.0.1 --port 8000
```

See [docs/walkthrough.md](docs/walkthrough.md) for a complete step-by-step walkthrough with screenshots.

---

## Testing

```bash
# Unit & offline tests (no Docker required)
uv run pytest -m "not lab"

# Full suite including live Docker lab integration tests
uv run pytest
```

---

## Documentation

* [Agent Walkthrough (with Screenshots)](docs/walkthrough.md)
* [Policy & Detector Reference](docs/policies.md)
* [System Architecture & Roles](docs/architecture.md)
* [Domain Glossary](GLOSSARY.md)
* [Project Roadmap](roadmap.md)
* [Architecture Decision Records (ADRs)](docs/adr/)
