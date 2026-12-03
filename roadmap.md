# Project Roadmap: pgAgent (`ai-agent-for-dba`)

This roadmap tracks the phased evolution of **pgAgent** from a deterministic self-healing core into a RAG-augmented PostgreSQL DBA Copilot, API platform, and benchmarked remediation system.

---

## Phase 1: Deterministic Core & Lab Foundation *(Completed)*
Focus: Establish safe, auditable, rule-based auto-remediation and a reproducible chaos-testing environment.

- [x] **Multi-Node Lab Topology:** Containerized PostgreSQL 17 Primary + Streaming Replica setup (`docker/`, `compose.yaml`).
- [x] **Dual-Database Architecture ([ADR-0002](docs/adr/0002-dual-database-target-store-split.md)):** Strict separation between `bluebox` (Monitored Target) and `appdb` (Agent Store) with least-privilege roles (`agent_ro`, `agent_exec`, `agent_store`).
- [x] **Health Inspection & Catalog Checks (`src/pgagent/checks/`):** Telemetry collection for table/index bloat, stale statistics, blocking sessions, replication lag, and XID wraparound age.
- [x] **Deterministic Policy Engine ([ADR-0001](docs/adr/0001-deterministic-policy-engine.md)):** Rule catalog and evaluation engine (`src/pgagent/policy/`) with `pglast` AST validation, rate limits, cooldowns, and Vacuum Futility / XID emergency ceiling gates.
- [x] **Least-Privilege Executor (`src/pgagent/executor/`):** Safe session termination (`Victim Record` capture + TOCTOU-safe SQL) and `SECURITY DEFINER` per-table `autovacuum` tuning ([ADR-0004](docs/adr/0004-security-definer-autovacuum-tuning.md), Issue #5).
- [x] **Expanded Remediation Playbooks (Issues #3, #4, #5, #6):**
  - `xid_wraparound` (`vacuum_freeze`), `index_bloat` (`reindex_concurrently`), `conn_exhaustion` (`terminate_idle_conn`), `runaway_query` (`cancel_backend`), `autovacuum_lag` (`tune_autovacuum` / `reset_autovacuum`).
  - High-risk escalate-only detectors: transitive `lock_wait`, `replication_lag`, `inactive_replication_slot`, `prepared_xact`, `sequence_exhaustion`, `deadlock`, `index_waste`.
- [x] **Chaos & Scenario Harness (`scenarios/`, `workload/`):** Reproducible fault injection, ground-truth `scenarios/catalog.py`, and calibration scripts.

---

## Phase 2: RAG Knowledge Base & On-Demand AI Copilot *(Completed)*
Focus: Implement `src/pgagent/rag/` and `src/pgagent/copilot/` to assist DBAs when deterministic policies escalate ([ADR-0003](docs/adr/0003-immediate-escalation-on-demand-copilot.md), Issues #7–#8).

- [x] **Agent Store `pgvector` Knowledge Base & Incident Memory (`src/pgagent/rag/`, Issue #7):**
  - Curated PostgreSQL 17 runbooks ingested into `appdb.agent.kb_chunks` via `pgagent seed-kb`.
  - Human-confirmed **Incident Memory** (`appdb.agent.incidents`) with HNSW vector similarity retrieval wrapped as untrusted data context (`<untrusted_data>`).
  - Immediate non-blocking **Escalation Alerting** (`[ESCALATE ALERT]`) and `pgagent escalations` CLI command.
- [x] **On-Demand Real-Time Advisory Copilot (`src/pgagent/copilot/`, Issue #8):**
  - Live `bluebox` telemetry snapshot + bounded read-only `EXPLAIN` (never `ANALYZE`) + RAG retrieval.
  - **Self-Consistency Voting** (`copilot_samples=3`) and **Critic** verification with deterministic offline fallback when no LLM key is configured.
  - Append-only diagnosis traces persisted to `appdb.agent.diagnoses`.
  - CLI integration: `pgagent diagnose --finding-id <uuid>` and `pgagent diagnose "<question>"`.

---

## Phase 3: Service API & Human-in-the-Loop Workflows *(Completed)*
Focus: Expose pgAgent's audit trail, live escalations, Copilot diagnosis, and Incident Memory over HTTP (Issue #9).

- [x] **FastAPI Service (`src/pgagent/api/`, Issue #9):**
  - `GET /health` — dual-database (`bluebox`, `appdb`) connectivity and runtime config summary.
  - `GET /audit` — recent immutable `AuditRecord` entries.
  - `GET /escalations` — open escalations enriched with live `bluebox` status (`still_active`, `shifted_target`, `shifted_or_resolved`).
  - `POST /diagnose` — on-demand Advisory Copilot diagnosis by `finding_id` or free-form question.
  - `POST /incidents/confirm` — human DBA confirmation (`resolved` / `false_positive`) persisted to Incident Memory.

---

## Phase 4: Policy Gate Upgrades, Medium-Tier Findings & A/B Benchmarking *(Planned — Issues #10–#21)*
Focus: Harden safety precondition gates per [ADR-0005](docs/adr/0005-policy-preconditions-escalate-on-gate-block.md), expand medium-tier detectors, and build an A/B benchmark suite.

- [ ] **Medium-Tier Findings & Policy Engine Side-Effect/Gate Upgrades (Issues #10–#18):**
  - New medium-tier findings (temp file / checkpoint / autovacuum tuning extensions: Issues #10, #13–#15).
  - Upgrade **Load Gate**, **Lock-Wait Gate**, and **Pooler Cap** preconditions to return `Verdict.ESCALATE` on gate block ([ADR-0005](docs/adr/0005-policy-preconditions-escalate-on-gate-block.md), Issues #16–#18).
  - Policy Engine side-effect accounting (Issue #11).
- [ ] **A/B Benchmark Harness & Reporting (Issues #12, #19–#21):**
  - Automated A/B benchmark runner comparing baseline vs. pgAgent under workload + chaos scenarios with JSON/Markdown reporting.
- [ ] **External Alerting & Fleet Management (Future):**
  - Slack/PagerDuty/GitHub webhook emitters and multi-cluster control plane.
