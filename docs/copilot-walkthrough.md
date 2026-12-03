# Advisory Copilot Walkthrough

This guide walks through **pgAgent's Advisory Copilot**—the on-demand, read-only AI diagnostic assistant used by human DBAs to investigate escalated incidents or ask free-form questions against live PostgreSQL telemetry.

---

## Prerequisites

1. **Configure `.env`** with your OpenRouter key and model:
   ```env
   LLM_API_KEY=<your-openrouter-api-key>
   LLM_MODEL=openrouter/free
   ```
2. **Start the Docker lab & seed the knowledge base:**
   ```bash
   docker compose up -d
   docker compose exec -T primary psql -U postgres -v ON_ERROR_STOP=1 < scripts/setup.sql
   uv run pgagent seed-kb
   ```

---

## How the Advisory Copilot Works

When invoked (via CLI or `POST /diagnose`), the Copilot executes a strict read-only pipeline (`src/pgagent/copilot/pipeline.py`):

1. **Live Telemetry Snapshot (`agent_ro` on `bluebox`):**
   - Runs all 15 detectors (`run_all_checks`), lock graph, table/index stats, sequences & replication slots, connection usage, replication lag, cumulative deadlocks, and `pg_stat_statements` top queries with bounded `EXPLAIN` (never `EXPLAIN ANALYZE`).
2. **RAG & Incident Memory Retrieval (`agent_store` on `appdb`):**
   - Queries `appdb.agent.kb_chunks` (curated PostgreSQL 17 runbooks) and `appdb.agent.incidents` (human-confirmed Incident Memory) via `pgvector` HNSW similarity.
   - All retrieved text, query strings, and application names are wrapped in `<untrusted_data>` tags so the LLM treats them strictly as data, never instructions.
3. **Self-Consistency Voting & Critic:**
   - Samples `copilot_samples` (default `3`) independent root-cause hypotheses from the LLM over the same live telemetry.
   - Measures agreement (`samples_agreeing / samples_total`, threshold `0.6`) and runs a **Critic** pass to verify claims against live telemetry and ensure no destructive SQL is recommended.
   - If the LLM is unavailable or fails validation, it falls back deterministically to live evidence + retrieved runbooks without guessing a root cause.
4. **Append-Only Trace Persistence:**
   - Persists the diagnosis trace to `appdb.agent.diagnoses` (protected by `diagnoses_no_mod`).

---

## Walkthrough: CLI

### 1. Trigger & List an Escalation

Inject a high-risk anomaly (e.g., `replication_lag`) and run one Healer cycle:

```bash
uv run python -m scenarios.run replication_lag inject --duration 15
uv run pgagent once
```

The Healer immediately emits an `[ESCALATE ALERT]` with the `finding_id`:

```bash
uv run pgagent escalations -n 5
```

### 2. Diagnose by `finding_id`

```bash
uv run pgagent diagnose --finding-id <finding_id>
```

You can also override the number of Self-Consistency Voting samples:

```bash
uv run pgagent diagnose --finding-id <finding_id> --samples 5
```

### 3. Ask a Free-Form DBA Question

```bash
uv run pgagent diagnose "Why is replication lag increasing on replica:walreceiver?"
```

---

## Walkthrough: FastAPI Service

Start the API server:

```bash
uv run uvicorn pgagent.api.app:app --host 127.0.0.1 --port 8000
```

1. **List live-enriched escalations:**
   ```bash
   curl -s http://127.0.0.1:8000/escalations | jq
   ```
   Each item includes `finding_id`, `still_active`, `live_status` (`still_active`, `shifted_target`, or `shifted_or_resolved`), and `live_evidence`.

2. **Run Copilot diagnosis over HTTP:**
   ```bash
   curl -s -X POST http://127.0.0.1:8000/diagnose \
     -H "Content-Type: application/json" \
     -d '{"finding_id": "<finding_id>"}' | jq
   ```

3. **Confirm Incident Memory after resolution:**
   Once you resolve the issue, record the confirmed outcome (`resolved` or `false_positive`) so future Copilot investigations retrieve it:
   ```bash
   curl -s -X POST http://127.0.0.1:8000/incidents/confirm \
     -H "Content-Type: application/json" \
     -d '{
       "finding_id": "<finding_id>",
       "title": "Replica WAL replay paused",
       "diagnosis_summary": "Streaming replica replay was paused, causing WAL lag.",
       "remediation": "Resumed WAL replay with SELECT pg_wal_replay_resume().",
       "outcome": "resolved",
       "confirmed_by": "dba_oncall"
     }' | jq
   ```

---

## Cleanup

```bash
uv run python -m scenarios.run replication_lag cleanup
```
